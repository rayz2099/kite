package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

const minimalConfigJSON = `{
  "log": {
    "disabled": true
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct-a"
    },
    {
      "type": "direct",
      "tag": "direct-b"
    },
    {
      "type": "selector",
      "tag": "proxy",
      "outbounds": ["direct-a", "direct-b"],
      "default": "direct-a"
    }
  ],
  "route": {
    "rules": [
      {
        "clash_mode": "global",
        "outbound": "proxy"
      },
      {
        "clash_mode": "direct",
        "outbound": "direct-a"
      }
    ],
    "final": "proxy"
  },
  "experimental": {
    "clash_api": {
      "default_mode": "rule"
    }
  }
}`

const minimalNoClashConfigJSON = `{
  "log": {
    "disabled": true
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct-only"
    }
  ],
  "route": {
    "final": "direct-only"
  }
}`

func TestManagerValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		config  string
		wantErr bool
	}{
		{
			name:    "valid minimal config",
			config:  minimalConfigJSON,
			wantErr: false,
		},
		{
			name:    "valid config without clash api",
			config:  minimalNoClashConfigJSON,
			wantErr: false,
		},
		{
			name:    "invalid json syntax",
			config:  `{"outbounds": [`,
			wantErr: true,
		},
		{
			name:    "unknown outbound type",
			config:  `{"outbounds":[{"type":"nonexistent","tag":"bad"}]}`,
			wantErr: true,
		},
		{
			name:    "empty input",
			config:  ``,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mgr := New(nil)
			ctx := t.Context()
			raw := []byte(tc.config)
			err := mgr.Validate(ctx, raw)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestManagerNotRunningErrors(t *testing.T) {
	t.Parallel()

	mgr := New(nil)
	ctx := t.Context()

	if err := mgr.Stop(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Stop() error = %v, want %v", err, ErrNotRunning)
	}
	if err := mgr.SetMode("rule"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("SetMode() error = %v, want %v", err, ErrNotRunning)
	}
	if _, err := mgr.PolicyGroups(); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("PolicyGroups() error = %v, want %v", err, ErrNotRunning)
	}
	if err := mgr.SelectOutbound("proxy", "direct-a"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("SelectOutbound() error = %v, want %v", err, ErrNotRunning)
	}
	if _, err := mgr.URLTestOutbound(ctx, "direct-a", ""); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("URLTestOutbound() error = %v, want %v", err, ErrNotRunning)
	}
	if _, err := mgr.URLTestGroup(ctx, "proxy", ""); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("URLTestGroup() error = %v, want %v", err, ErrNotRunning)
	}
}

func TestManagerLifecycleAndControls(t *testing.T) {
	t.Parallel()

	mgr := New(nil)
	ctx := t.Context()
	cfg := []byte(minimalConfigJSON)

	st := mgr.Status()
	if st.Running {
		t.Fatalf("initial Status.Running = true, want false")
	}

	err := mgr.Start(ctx, "prof-1", cfg)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Stop(context.Background())
	})

	if dupErr := mgr.Start(ctx, "prof-1", cfg); !errors.Is(dupErr, ErrAlreadyRunning) {
		t.Fatalf("duplicate Start() error = %v, want %v", dupErr, ErrAlreadyRunning)
	}

	st = mgr.Status()
	if !st.Running {
		t.Fatalf("Status.Running = false, want true")
	}
	if st.ActiveProfile != "prof-1" {
		t.Fatalf("Status.ActiveProfile = %q, want %q", st.ActiveProfile, "prof-1")
	}
	if st.TUNEnabled {
		t.Fatalf("Status.TUNEnabled = true, want false")
	}
	if st.StartedAt.IsZero() {
		t.Fatalf("Status.StartedAt is zero")
	}
	if st.Mode != "rule" {
		t.Fatalf("Status.Mode = %q, want %q", st.Mode, "rule")
	}
	if !slices.Contains(st.Modes, "global") || !slices.Contains(st.Modes, "direct") {
		t.Fatalf("Status.Modes = %v, want global and direct included", st.Modes)
	}

	if err = mgr.SetMode("global"); err != nil {
		t.Fatalf("SetMode(global) error = %v", err)
	}
	if gotMode := mgr.Status().Mode; gotMode != "global" {
		t.Fatalf("Status.Mode after SetMode = %q, want %q", gotMode, "global")
	}
	if err = mgr.SetMode("nonexistent"); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("SetMode(nonexistent) error = %v, want %v", err, ErrInvalidMode)
	}

	groups, err := mgr.PolicyGroups()
	if err != nil {
		t.Fatalf("PolicyGroups() error = %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("len(PolicyGroups) = %d, want 1", len(groups))
	}
	grp := groups[0]
	if grp.Tag != "proxy" || grp.Type != "selector" || grp.Now != "direct-a" {
		t.Fatalf("unexpected group info: %+v", grp)
	}

	if err = mgr.SelectOutbound("proxy", "direct-b"); err != nil {
		t.Fatalf("SelectOutbound() error = %v", err)
	}
	groups, err = mgr.PolicyGroups()
	if err != nil {
		t.Fatalf("PolicyGroups() after select error = %v", err)
	}
	if groups[0].Now != "direct-b" {
		t.Fatalf("group.Now = %q, want %q", groups[0].Now, "direct-b")
	}

	if err = mgr.SelectOutbound("missing-group", "direct-a"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("SelectOutbound(missing-group) error = %v, want %v", err, ErrGroupNotFound)
	}
	if err = mgr.SelectOutbound("direct-a", "direct-b"); !errors.Is(err, ErrNotSelectable) {
		t.Fatalf("SelectOutbound(direct-a) error = %v, want %v", err, ErrNotSelectable)
	}
	if err = mgr.SelectOutbound("proxy", "missing-node"); !errors.Is(err, ErrOutboundNotFound) {
		t.Fatalf("SelectOutbound(missing-node) error = %v, want %v", err, ErrOutboundNotFound)
	}

	if err = mgr.Reload(ctx, "prof-bad", []byte(`{invalid`)); err == nil {
		t.Fatalf("Reload(invalid) expected error, got nil")
	}
	if !mgr.Status().Running || mgr.Status().ActiveProfile != "prof-1" {
		t.Fatalf("failed Reload altered running state: %+v", mgr.Status())
	}

	noClashCfg := []byte(minimalNoClashConfigJSON)
	if err = mgr.Reload(ctx, "prof-2", noClashCfg); err != nil {
		t.Fatalf("Reload(prof-2) error = %v", err)
	}
	st = mgr.Status()
	if !st.Running || st.ActiveProfile != "prof-2" || st.Mode != "rule" {
		t.Fatalf("Status after Reload = %+v", st)
	}

	if err = mgr.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if mgr.Status().Running {
		t.Fatalf("Status.Running after Stop = true, want false")
	}
}

func TestManagerURLTest(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	mgr := New(nil)
	ctx := t.Context()
	cfg := []byte(minimalConfigJSON)

	if err := mgr.Start(ctx, "prof-test", cfg); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Stop(context.Background())
	})

	delay, err := mgr.URLTestOutbound(ctx, "direct-a", srv.URL)
	if err != nil {
		t.Fatalf("URLTestOutbound() error = %v", err)
	}
	if delay == 0 {
		// 本地回环延迟可能为 0ms，仍应记录到历史缓存中。
		t.Logf("local loopback delay = %dms", delay)
	}

	delays, err := mgr.URLTestGroup(ctx, "proxy", srv.URL)
	if err != nil {
		t.Fatalf("URLTestGroup() error = %v", err)
	}
	if len(delays) != 2 {
		t.Fatalf("len(URLTestGroup delays) = %d, want 2: %v", len(delays), delays)
	}

	groups, err := mgr.PolicyGroups()
	if err != nil {
		t.Fatalf("PolicyGroups() error = %v", err)
	}
	if len(groups[0].Delays) != 2 {
		t.Fatalf("cached delays count = %d, want 2: %v", len(groups[0].Delays), groups[0].Delays)
	}
}

func TestResolveCacheFilePath(t *testing.T) {
	t.Parallel()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() error = %v", err)
	}
	absTarget := filepath.Join(t.TempDir(), "nested", "cache.db")

	tests := []struct {
		name     string
		opts     option.Options
		wantPath string
	}{
		{
			name:     "nil experimental is noop",
			opts:     option.Options{},
			wantPath: "",
		},
		{
			name: "disabled cache file keeps relative path untouched",
			opts: option.Options{
				Experimental: &option.ExperimentalOptions{
					CacheFile: &option.CacheFileOptions{
						Enabled: false,
						Path:    "cache.db",
					},
				},
			},
			wantPath: "cache.db",
		},
		{
			name: "enabled empty path resolves to wd cache.db",
			opts: option.Options{
				Experimental: &option.ExperimentalOptions{
					CacheFile: &option.CacheFileOptions{
						Enabled: true,
						Path:    "",
					},
				},
			},
			wantPath: filepath.Join(wd, defaultCacheFile),
		},
		{
			name: "enabled relative path resolves against wd",
			opts: option.Options{
				Experimental: &option.ExperimentalOptions{
					CacheFile: &option.CacheFileOptions{
						Enabled: true,
						Path:    "cache.db",
					},
				},
			},
			wantPath: filepath.Join(wd, "cache.db"),
		},
		{
			name: "enabled absolute path creates parent dir",
			opts: option.Options{
				Experimental: &option.ExperimentalOptions{
					CacheFile: &option.CacheFileOptions{
						Enabled: true,
						Path:    absTarget,
					},
				},
			},
			wantPath: absTarget,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := tc.opts
			if err := resolveCacheFilePath(&opts); err != nil {
				t.Fatalf("resolveCacheFilePath() unexpected error: %v", err)
			}
			if opts.Experimental == nil || opts.Experimental.CacheFile == nil {
				return
			}
			got := opts.Experimental.CacheFile.Path
			if got != tc.wantPath {
				t.Fatalf("CacheFile.Path = %q, want %q", got, tc.wantPath)
			}
			if opts.Experimental.CacheFile.Enabled {
				parentDir := filepath.Dir(got)
				info, statErr := os.Stat(parentDir)
				if statErr != nil || !info.IsDir() {
					t.Fatalf("expected parent dir %q to exist, err=%v", parentDir, statErr)
				}
			}
		})
	}
}

func TestResolveCacheTargetPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		rawPath string
		wd      string
		goos    string
		want    string
	}{
		{
			name:    "darwin root wd redirects relative path to system app support",
			rawPath: "cache.db",
			wd:      "/",
			goos:    "darwin",
			want:    filepath.Join(darwinCacheBaseDir, "cache.db"),
		},
		{
			name:    "non-darwin root wd redirects relative path to temp dir",
			rawPath: "cache.db",
			wd:      "/",
			goos:    "linux",
			want:    filepath.Clean(filepath.Join(os.TempDir(), "cache.db")),
		},
		{
			name:    "normal wd joins relative path directly",
			rawPath: "sub/cache.db",
			wd:      "/Users/test/work",
			goos:    "darwin",
			want:    filepath.Clean("/Users/test/work/sub/cache.db"),
		},
		{
			name:    "absolute path preserved regardless of root wd",
			rawPath: "/Users/test/Library/Application Support/Kite/cache.db",
			wd:      "/",
			goos:    "darwin",
			want:    filepath.Clean("/Users/test/Library/Application Support/Kite/cache.db"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := resolveCacheTargetPath(tc.rawPath, tc.wd, tc.goos)
			if got != tc.want {
				t.Fatalf("resolveCacheTargetPath(%q, %q, %q) = %q, want %q", tc.rawPath, tc.wd, tc.goos, got, tc.want)
			}
		})
	}
}

func TestManagerValidateDynamicInterfaces(t *testing.T) {
	t.Parallel()

	activeFlags := net.FlagUp | net.FlagRunning
	tests := []struct {
		name    string
		bind    string
		sockets []string
		ifaces  []NetInterface
		wantErr bool
	}{
		{
			name:    "auto:wireguard validates when vpn active",
			bind:    "auto:wireguard",
			sockets: []string{"/var/run/wireguard/utun8.sock"},
			ifaces: []NetInterface{
				{Name: "utun8", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.200.0.2/24")}},
			},
			wantErr: false,
		},
		{
			name:    "auto:wireguard validates when vpn offline",
			bind:    "auto:wireguard",
			wantErr: false,
		},
		{
			name: "auto:tailscale validates when active",
			bind: "auto:tailscale",
			ifaces: []NetInterface{
				{Name: "utun4", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "100.64.10.2/32")}},
			},
			wantErr: false,
		},
		{
			name: "auto:cidr validates with valid cidr",
			bind: "auto:cidr:172.24.0.0/16",
			ifaces: []NetInterface{
				{Name: "utun9", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "172.24.1.2/24")}},
			},
			wantErr: false,
		},
		{
			name:    "invalid auto:cidr fails validation",
			bind:    "auto:cidr:invalid",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mgr := New(nil)
			mgr.probe = &stubInterfaceProbe{
				sockets: tc.sockets,
				ifaces:  tc.ifaces,
			}

			cfg := []byte(`{
				"log": {"disabled": true},
				"outbounds": [
					{"type": "direct", "tag": "dyn-direct", "bind_interface": "` + tc.bind + `"}
				],
				"route": {"final": "dyn-direct"}
			}`)
			err := mgr.Validate(t.Context(), cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestManagerDynamicInterfaceWatcherAutoReload(t *testing.T) {
	t.Parallel()

	activeFlags := net.FlagUp | net.FlagRunning
	probe := &stubInterfaceProbe{
		ifaces: []NetInterface{
			{Name: "en0", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "192.168.1.20/24")}},
		},
	}

	mgr := New(nil)
	mgr.probe = probe
	mgr.watchInterval = 15 * time.Millisecond

	cfg := []byte(`{
		"log": {"disabled": true},
		"outbounds": [
			{"type": "direct", "tag": "wg-direct", "bind_interface": "auto:wireguard"}
		],
		"route": {"final": "wg-direct"}
	}`)

	ctx := t.Context()
	if err := mgr.Start(ctx, "prof-dyn", cfg); err != nil {
		t.Fatalf("Start() with offline VPN error = %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Stop(context.Background())
	})

	initialBindings := mgr.InterfaceBindings()
	if got := initialBindings["wg-direct"]; got != "" {
		t.Fatalf("initial binding = %q, want empty when VPN offline", got)
	}
	firstStartedAt := mgr.Status().StartedAt

	// 模拟 WireGuard 上线分配 utun8，验证后台巡检触发自动热重载。
	probe.setState(
		[]string{"/var/run/wireguard/utun8.sock"},
		[]NetInterface{
			{Name: "utun8", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.200.0.8/24")}},
		},
	)
	waitForBinding(t, mgr, "wg-direct", "utun8")
	secondStartedAt := mgr.Status().StartedAt
	if !secondStartedAt.After(firstStartedAt) {
		t.Fatalf("expected Core hot-reload after VPN came up: first=%v second=%v", firstStartedAt, secondStartedAt)
	}

	// 模拟 wireguard-go 重启漂移到 utun12，验证自动重新绑定。
	probe.setState(
		[]string{"/var/run/wireguard/utun12.sock"},
		[]NetInterface{
			{Name: "utun12", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.200.0.12/24")}},
		},
	)
	waitForBinding(t, mgr, "wg-direct", "utun12")

	// 模拟 WireGuard 下线，验证移除 bind_interface 并保持 Core 运行。
	probe.setState(nil, nil)
	waitForBinding(t, mgr, "wg-direct", "")
	if !mgr.Status().Running {
		t.Fatalf("expected Core to remain running after VPN went offline")
	}

	if err := mgr.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
}

func waitForBinding(t *testing.T, mgr *Manager, key, want string) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bindings := mgr.InterfaceBindings()
		if bindings[key] == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for binding[%q] = %q, got %v", key, want, mgr.InterfaceBindings())
}

func TestManagerSetModeFromNonRuleDefault(t *testing.T) {
	t.Parallel()

	makeConfig := func(globalMode, directMode, defaultMode string) []byte {
		return []byte(`{
  "log": { "disabled": true },
  "outbounds": [
    { "type": "direct", "tag": "direct-a" },
    { "type": "selector", "tag": "proxy", "outbounds": ["direct-a"], "default": "direct-a" }
  ],
  "route": {
    "rules": [
      { "clash_mode": "` + globalMode + `", "outbound": "proxy" },
      { "clash_mode": "` + directMode + `", "outbound": "direct-a" }
    ],
    "final": "proxy"
  },
  "experimental": {
    "clash_api": { "default_mode": "` + defaultMode + `" }
  }
}`)
	}

	tests := []struct {
		name        string
		cfg         []byte
		wantInit    string
		wantRuleTag string
		wantModes   []string
	}{
		{
			name:        "lowercase global default",
			cfg:         makeConfig("global", "direct", "global"),
			wantInit:    "global",
			wantRuleTag: "rule",
			wantModes:   []string{"rule", "direct", "global"},
		},
		{
			name:        "lowercase direct default",
			cfg:         makeConfig("global", "direct", "direct"),
			wantInit:    "direct",
			wantRuleTag: "rule",
			wantModes:   []string{"rule", "direct", "global"},
		},
		{
			name:        "titlecase rules with lowercase global default",
			cfg:         makeConfig("Global", "Direct", "global"),
			wantInit:    "Global",
			wantRuleTag: "Rule",
			wantModes:   []string{"Rule", "Global", "Direct"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mgr := New(nil)
			ctx := t.Context()
			if err := mgr.Start(ctx, "mode-test", tc.cfg); err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			t.Cleanup(func() {
				_ = mgr.Stop(context.Background())
			})

			st := mgr.Status()
			if st.Mode != tc.wantInit {
				t.Fatalf("initial Mode = %q, want %q", st.Mode, tc.wantInit)
			}
			if !slices.Equal(st.Modes, tc.wantModes) {
				t.Fatalf("Modes = %v, want %v", st.Modes, tc.wantModes)
			}

			for _, target := range []string{"rule", "direct", "global", "rule"} {
				if err := mgr.SetMode(target); err != nil {
					t.Fatalf("SetMode(%q) error = %v", target, err)
				}
			}
			if got := mgr.Status().Mode; got != tc.wantRuleTag {
				t.Fatalf("final Mode = %q, want %q", got, tc.wantRuleTag)
			}

			// 校验 Reload 后同样保留 rule 模式且可正常切换。
			if err := mgr.Reload(ctx, "mode-test", tc.cfg); err != nil {
				t.Fatalf("Reload() error = %v", err)
			}
			if err := mgr.SetMode("rule"); err != nil {
				t.Fatalf("SetMode(rule) after Reload error = %v", err)
			}
		})
	}
}

func TestLinuxIPv6Guard(t *testing.T) {
	t.Parallel()

	t.Run("isLinuxIPv6Disabled", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name  string
			files map[string]string
			want  bool
		}{
			{
				name:  "all disabled",
				files: map[string]string{"/proc/sys/net/ipv6/conf/all/disable_ipv6": "1\n"},
				want:  true,
			},
			{
				name: "default disabled but all enabled keeps IPv6",
				files: map[string]string{
					"/proc/sys/net/ipv6/conf/all/disable_ipv6":     "0\n",
					"/proc/sys/net/ipv6/conf/default/disable_ipv6": "1\n",
				},
				want: false,
			},
			{
				name: "enabled",
				files: map[string]string{
					"/proc/sys/net/ipv6/conf/all/disable_ipv6":     "0\n",
					"/proc/sys/net/ipv6/conf/default/disable_ipv6": "0\n",
				},
				want: false,
			},
			{
				name:  "missing sysctl files",
				files: map[string]string{},
				want:  false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				got := isLinuxIPv6Disabled(func(path string) ([]byte, error) {
					val, ok := tc.files[path]
					if !ok {
						return nil, os.ErrNotExist
					}
					return []byte(val), nil
				})
				if got != tc.want {
					t.Fatalf("isLinuxIPv6Disabled() = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("stripTUNIPv6Addresses keeps IPv4 only on tun inbound", func(t *testing.T) {
		t.Parallel()

		v4 := mustPrefix(t, "198.18.0.1/30")
		v6 := mustPrefix(t, "fdfe:dcba:9876::1/126")
		opts := &option.Options{
			Inbounds: []option.Inbound{
				{
					Type: "mixed",
					Tag:  "mixed-in",
				},
				{
					Type: "tun",
					Tag:  "tun-in",
					Options: &option.TunInboundOptions{
						Address:      []netip.Prefix{v4, v6},
						Inet6Address: []netip.Prefix{v6},
					},
				},
			},
		}
		stripTUNIPv6Addresses(opts)

		tunOpts := opts.Inbounds[1].Options.(*option.TunInboundOptions)
		if !slices.Equal(tunOpts.Address, []netip.Prefix{v4}) {
			t.Fatalf("tun Address = %v, want [%v]", tunOpts.Address, v4)
		}
		if len(tunOpts.Inet6Address) != 0 {
			t.Fatalf("tun Inet6Address = %v, want empty", tunOpts.Inet6Address)
		}
	})
}

func TestHostGlobalIPv6Adaptation(t *testing.T) {
	t.Parallel()

	activeFlags := net.FlagUp | net.FlagRunning
	loopbackFlags := net.FlagUp | net.FlagRunning | net.FlagLoopback
	downFlags := net.Flags(0)

	t.Run("hasHostGlobalIPv6", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name   string
			ifaces []NetInterface
			want   bool
		}{
			{
				name: "ipv4 only with link-local ipv6",
				ifaces: []NetInterface{
					{
						Name:  "en0",
						Flags: activeFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "192.168.160.30/24"),
							mustPrefix(t, "fe80::856:60ab:e6c9:6465/64"),
						},
					},
				},
				want: false,
			},
			{
				name: "tailscale ULA and kite TUN ULA are excluded",
				ifaces: []NetInterface{
					{
						Name:  "utun4",
						Flags: activeFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "100.64.10.2/32"),
							mustPrefix(t, "fd7a:115c:a1e0::1234/128"),
						},
					},
					{
						Name:  "utun11",
						Flags: activeFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "198.18.0.1/30"),
							mustPrefix(t, "fdfe:dcba:9876::1/126"),
						},
					},
				},
				want: false,
			},
			{
				name: "loopback and down global ipv6 are excluded",
				ifaces: []NetInterface{
					{
						Name:  "lo0",
						Flags: loopbackFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "::1/128"),
							mustPrefix(t, "2409:8a1e:9311:ba41::1/64"),
						},
					},
					{
						Name:  "en1",
						Flags: downFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "2409:8a1e:9311:ba41::2/64"),
						},
					},
				},
				want: false,
			},
			{
				name: "active physical global ipv6 returns true",
				ifaces: []NetInterface{
					{
						Name:  "en0",
						Flags: activeFlags,
						Addrs: []netip.Prefix{
							mustPrefix(t, "192.168.160.30/24"),
							mustPrefix(t, "2409:8a1e:9311:ba41::446/64"),
						},
					},
				},
				want: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				got := hasHostGlobalIPv6(tc.ifaces)
				if got != tc.want {
					t.Fatalf("hasHostGlobalIPv6() = %v, want %v", got, tc.want)
				}
			})
		}
	})

	const dualStackConfigJSON = `{
  "log": {"disabled": true},
  "dns": {
    "servers": [
      {"type": "local", "tag": "direct-dns"}
    ]
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
      "auto_route": false
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct-out",
      "domain_resolver": {"server": "direct-dns", "strategy": "prefer_ipv6"}
    },
    {
      "type": "http",
      "tag": "proxy-node",
      "server": "127.0.0.1",
      "server_port": 8080,
      "domain_resolver": {"server": "direct-dns", "strategy": "prefer_ipv6"}
    }
  ]
}`

	t.Run("prepareCoreOptions strips TUN IPv6 and downgrades direct on ipv4-only host", func(t *testing.T) {
		t.Parallel()

		probe := &stubInterfaceProbe{
			ifaces: []NetInterface{
				{
					Name:  "en0",
					Flags: activeFlags,
					Addrs: []netip.Prefix{
						mustPrefix(t, "192.168.160.30/24"),
						mustPrefix(t, "fe80::856:60ab:e6c9:6465/64"),
					},
				},
			},
		}

		opts, tunEnabled, hostIPv6, hasTUNIPv6, err := prepareCoreOptions(t.Context(), []byte(dualStackConfigJSON), probe, nil)
		if err != nil {
			t.Fatalf("prepareCoreOptions(): %v", err)
		}
		if !tunEnabled || !hasTUNIPv6 || hostIPv6 {
			t.Fatalf("flags = (tun=%v, hasTUNIPv6=%v, hostIPv6=%v), want (true, true, false)", tunEnabled, hasTUNIPv6, hostIPv6)
		}

		tunOpts := opts.Inbounds[0].Options.(*option.TunInboundOptions)
		wantV4 := mustPrefix(t, "198.18.0.1/30")
		if !slices.Equal(tunOpts.Address, []netip.Prefix{wantV4}) {
			t.Fatalf("tun Address = %v, want [%v]", tunOpts.Address, wantV4)
		}

		directOpts := opts.Outbounds[0].Options.(*option.DirectOutboundOptions)
		if directOpts.DomainResolver.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
			t.Fatalf("direct-out strategy = %v, want ipv4_only", directOpts.DomainResolver.Strategy)
		}

		proxyOpts := opts.Outbounds[1].Options.(*option.HTTPOutboundOptions)
		if proxyOpts.DomainResolver.Strategy != option.DomainStrategy(C.DomainStrategyPreferIPv6) {
			t.Fatalf("proxy-node strategy = %v, want prefer_ipv6", proxyOpts.DomainResolver.Strategy)
		}
	})

	t.Run("prepareCoreOptions keeps TUN IPv6 and direct strategy on dual-stack host", func(t *testing.T) {
		t.Parallel()

		probe := &stubInterfaceProbe{
			ifaces: []NetInterface{
				{
					Name:  "en0",
					Flags: activeFlags,
					Addrs: []netip.Prefix{
						mustPrefix(t, "192.168.160.30/24"),
						mustPrefix(t, "2409:8a1e:9311:ba41::446/64"),
					},
				},
			},
		}

		opts, tunEnabled, hostIPv6, hasTUNIPv6, err := prepareCoreOptions(t.Context(), []byte(dualStackConfigJSON), probe, nil)
		if err != nil {
			t.Fatalf("prepareCoreOptions(): %v", err)
		}
		if !tunEnabled || !hasTUNIPv6 || !hostIPv6 {
			t.Fatalf("flags = (tun=%v, hasTUNIPv6=%v, hostIPv6=%v), want (true, true, true)", tunEnabled, hasTUNIPv6, hostIPv6)
		}

		tunOpts := opts.Inbounds[0].Options.(*option.TunInboundOptions)
		wantAddrs := []netip.Prefix{
			mustPrefix(t, "198.18.0.1/30"),
			mustPrefix(t, "fdfe:dcba:9876::1/126"),
		}
		if !slices.Equal(tunOpts.Address, wantAddrs) {
			t.Fatalf("tun Address = %v, want %v", tunOpts.Address, wantAddrs)
		}

		directOpts := opts.Outbounds[0].Options.(*option.DirectOutboundOptions)
		if directOpts.DomainResolver.Strategy != option.DomainStrategy(C.DomainStrategyPreferIPv6) {
			t.Fatalf("direct-out strategy = %v, want prefer_ipv6", directOpts.DomainResolver.Strategy)
		}
	})
}
