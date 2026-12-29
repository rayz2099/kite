package mitm

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeADBRunner struct {
	calls []string
	fn    func(args []string) (string, error)
}

func (f *fakeADBRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	key := strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if f.fn != nil {
		return f.fn(args)
	}
	return "", nil
}

func TestParseADBDevices(t *testing.T) {
	t.Parallel()

	raw := `List of devices attached
* daemon not running; starting now at tcp:5037
emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1
192.168.160.23:5555    device product:alioth model:M2012K11AC device:alioth transport_id:2
abcdef123456           offline transport_id:3
`
	got := parseADBDevices(raw)
	if len(got) != 3 {
		t.Fatalf("len(parseADBDevices) = %d, want 3: %+v", len(got), got)
	}
	if got[0].Serial != "emulator-5554" || !got[0].IsEmulator || got[0].Model != "sdk_gphone64_arm64" {
		t.Fatalf("unexpected device[0]: %+v", got[0])
	}
	if got[1].Serial != "192.168.160.23:5555" || got[1].IsEmulator || got[1].Model != "M2012K11AC" {
		t.Fatalf("unexpected device[1]: %+v", got[1])
	}
	if got[2].Serial != "abcdef123456" || got[2].State != "offline" {
		t.Fatalf("unexpected device[2]: %+v", got[2])
	}
}

func TestSetupAndroidDeviceScenarios(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		devicesOut     string
		opts           AndroidSetupOptions
		runnerFn       func(args []string, rootCalled *bool) (string, error)
		wantErrSubstr  string
		wantProxy      string
		wantReverse    bool
		wantCAInjected bool
		wantCAMethod   string
		wantNoteSubstr string
	}{
		{
			name:       "non-rooted physical phone usb reverse",
			devicesOut: "List of devices attached\nph123 device model:M2012K11AC device:alioth\n",
			opts:       AndroidSetupOptions{Mode: "usb", ProxyPort: 1099, InjectSystemCA: true},
			runnerFn: func(args []string, _ *bool) (string, error) {
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, "getprop ro.build.version.sdk"):
					return "33", nil
				case strings.Contains(joined, "getprop ro.kernel.qemu"):
					return "0", nil
				case strings.Contains(joined, "settings get global http_proxy"):
					return "null", nil
				case strings.Contains(joined, "id -u"):
					return "2000", nil
				case strings.Contains(joined, "su -c id"):
					return "", errors.New("su: not found")
				case strings.Contains(joined, "if [ -f"):
					return "0", nil
				default:
					return "", nil
				}
			},
			wantProxy:      "127.0.0.1:1099",
			wantReverse:    true,
			wantCAInjected: false,
			wantCAMethod:   "skipped_no_root",
			wantNoteSubstr: "Android 7+",
		},
		{
			name:       "android 14 emulator auto adb root and apex tmpfs",
			devicesOut: "List of devices attached\nemulator-5554 device model:sdk_gphone64_arm64 device:emu64a\n",
			opts:       AndroidSetupOptions{Mode: "usb", ProxyPort: 1088, InjectSystemCA: true},
			runnerFn: func(args []string, rootCalled *bool) (string, error) {
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, "getprop ro.build.version.sdk"):
					return "34", nil
				case strings.Contains(joined, "settings get global http_proxy"):
					return ":0", nil
				case strings.HasSuffix(joined, " root"):
					*rootCalled = true
					return "restarting adbd as root", nil
				case strings.Contains(joined, "id -u"):
					if *rootCalled {
						return "0", nil
					}
					return "2000", nil
				case strings.Contains(joined, "su -c id"):
					return "", errors.New("not found")
				case strings.Contains(joined, "if [ -f"):
					return "0", nil
				default:
					return "", nil
				}
			},
			wantProxy:      "127.0.0.1:1088",
			wantReverse:    true,
			wantCAInjected: true,
			wantCAMethod:   "tmpfs_apex",
			wantNoteSubstr: "Conscrypt APEX",
		},
		{
			name:          "multiple devices without serial returns error",
			devicesOut:    "List of devices attached\ndev1 device model:A\ndev2 device model:B\n",
			opts:          AndroidSetupOptions{Mode: "usb", ProxyPort: 1088, InjectSystemCA: true},
			wantErrSubstr: "multiple android devices connected",
		},
		{
			name:          "lan mode requires proxy host",
			devicesOut:    "List of devices attached\ndev1 device model:A\n",
			opts:          AndroidSetupOptions{Mode: "lan", ProxyPort: 1088},
			wantErrSubstr: "proxy host is required",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ca, err := NewCAManager(t.TempDir())
			if err != nil {
				t.Fatalf("NewCAManager: %v", err)
			}
			if err := ca.Ensure(); err != nil {
				t.Fatalf("Ensure: %v", err)
			}

			var rootCalled bool
			runner := &fakeADBRunner{
				fn: func(args []string) (string, error) {
					if strings.Join(args, " ") == "devices -l" {
						return tc.devicesOut, nil
					}
					if tc.runnerFn != nil {
						return tc.runnerFn(args, &rootCalled)
					}
					return "", nil
				},
			}

			res, err := setupAndroidDeviceWithRunner(context.Background(), runner, ca, tc.opts)
			if tc.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("setupAndroidDeviceWithRunner: %v", err)
			}
			if res.ProxyAddress != tc.wantProxy || res.ReverseActive != tc.wantReverse {
				t.Fatalf("proxy/reverse = (%q, %v), want (%q, %v)", res.ProxyAddress, res.ReverseActive, tc.wantProxy, tc.wantReverse)
			}
			if res.SystemCAInjected != tc.wantCAInjected || res.SystemCAMethod != tc.wantCAMethod {
				t.Fatalf("CA = (%v, %q), want (%v, %q)", res.SystemCAInjected, res.SystemCAMethod, tc.wantCAInjected, tc.wantCAMethod)
			}
			if tc.wantNoteSubstr != "" && !strings.Contains(strings.Join(res.Notes, " "), tc.wantNoteSubstr) {
				t.Fatalf("notes = %v, want substring %q", res.Notes, tc.wantNoteSubstr)
			}
		})
	}
}

func TestCleanupAndroidDevice(t *testing.T) {
	t.Parallel()

	runner := &fakeADBRunner{
		fn: func(args []string) (string, error) {
			if strings.Join(args, " ") == "devices -l" {
				return "List of devices attached\nph1 device model:Pixel\n", nil
			}
			return "", nil
		},
	}

	if err := cleanupAndroidDeviceWithRunner(context.Background(), runner, "", 1099); err != nil {
		t.Fatalf("cleanupAndroidDeviceWithRunner: %v", err)
	}
	joined := strings.Join(runner.calls, "\n")
	for _, want := range []string{
		"-s ph1 shell settings put global http_proxy :0",
		"-s ph1 shell settings delete global http_proxy",
		"-s ph1 reverse --remove tcp:1099",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected call %q in:\n%s", want, joined)
		}
	}
}

func TestAndroidShellQuotingPrecedenceAndValidation(t *testing.T) {
	t.Parallel()

	// 验证 chcon 被分号隔离，&& 链失败不会被 || true 吞掉，且末尾清理远端临时证书。
	script, method := buildAndroidTmpfsOverlayScript("/data/local/tmp/deadbeef.0", "deadbeef.0", 34)
	if method != "tmpfs_apex" {
		t.Fatalf("method = %q, want tmpfs_apex", method)
	}
	if strings.Contains(script, "&& chcon") {
		t.Fatalf("chcon must not be chained with && before || true:\n%s", script)
	}
	if !strings.Contains(script, "; chcon u:object_r:system_file:s0") || !strings.Contains(script, "; rm -f '/data/local/tmp/deadbeef.0'") {
		t.Fatalf("unexpected overlay script:\n%s", script)
	}

	// 验证 su -c 参数被单引号完整包裹。
	ca, err := NewCAManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewCAManager: %v", err)
	}
	if err := ca.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	runner := &fakeADBRunner{}
	_, err = injectAndroidSystemCA(context.Background(), runner, ca, AndroidDevice{
		Serial:   "rooted1",
		RootMode: "su",
		SDKInt:   33,
	})
	if err != nil {
		t.Fatalf("injectAndroidSystemCA: %v", err)
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "shell su -c 'set -e;") {
		t.Fatalf("expected single-quoted su -c call, got:\n%s", joined)
	}

	// 验证 proxyHost 拒绝命令注入字符。
	if err := validateAndroidProxyHost("192.168.1.10; id"); err == nil {
		t.Fatalf("expected error for shell metacharacters in proxyHost")
	}
	if err := validateAndroidProxyHost("192.168.1.10"); err != nil {
		t.Fatalf("unexpected error for valid IPv4: %v", err)
	}
}
