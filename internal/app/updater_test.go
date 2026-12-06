package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/profile"
)

func buildAtomFeedXML(baseURL string, tags ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	b.WriteString(`<feed xmlns="http://www.w3.org/2005/Atom">`)
	b.WriteString(`<title>Release notes from kite</title>`)
	for _, tag := range tags {
		fmt.Fprintf(&b, `<entry><id>tag:github.com,2008:Repository/1/%s</id><updated>2026-12-04T12:00:00Z</updated><link rel="alternate" type="text/html" href="%s/releases/tag/%s"/><title>%s</title><content type="html">Release %s</content></entry>`,
			tag, baseURL, tag, tag, tag)
	}
	b.WriteString(`</feed>`)
	return b.String()
}

func TestSelectAssetFromChecksums(t *testing.T) {
	t.Parallel()

	legacySums := strings.Join([]string{
		"6270eff0831f7916390d88776e6733f4ee439f4dbbd89d2cd07f93fca870b085  kite-v0.0.2-alpha.5-darwin-amd64.dmg",
		"13f828dbd2266e6c9429ca76d99c4bf3c13adaca73d5b1ae31903f246808cd63  kite-v0.0.2-alpha.5-darwin-arm64.dmg",
		"386e744ec4db33529ac5f258eac304ab97137dd46a432a56344a2fe2b251a6c5  kite-v0.0.2-alpha.5-windows-amd64-setup.exe",
		"4dc5681ef1ae3cf8b0aeb722b63329cb418cbb18c0278ba5bec4a716a82d9eaa  kite-v0.0.2-alpha.5-windows-arm64-setup.exe",
		"c67553c6ce726e3b41fcdb37a7b6c309613bf8f822b76ae9fd78fe1f7bd2b143  kite_0.0.2~alpha.5_amd64.deb",
		"01606444800451b40b85e9044e9448b1c3e7335ce09ac9a34b9937256cdfd30e  kite_0.0.2~alpha.5_arm64.deb",
	}, "\n")

	v003Sums := strings.Join([]string{
		"6270eff0831f7916390d88776e6733f4ee439f4dbbd89d2cd07f93fca870b085  kite-v0.0.3-darwin-amd64.dmg",
		"13f828dbd2266e6c9429ca76d99c4bf3c13adaca73d5b1ae31903f246808cd63  kite-v0.0.3-darwin-arm64.dmg",
		"386e744ec4db33529ac5f258eac304ab97137dd46a432a56344a2fe2b251a6c5  kite-v0.0.3-windows-amd64-setup.exe",
		"4dc5681ef1ae3cf8b0aeb722b63329cb418cbb18c0278ba5bec4a716a82d9eaa  kite-v0.0.3-windows-arm64-setup.exe",
		"c67553c6ce726e3b41fcdb37a7b6c309613bf8f822b76ae9fd78fe1f7bd2b143  kite-v0.0.3-linux-amd64.deb",
		"a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0  kite-v0.0.3-linux-amd64.rpm",
		"01606444800451b40b85e9044e9448b1c3e7335ce09ac9a34b9937256cdfd30e  kite-v0.0.3-linux-arm64.deb",
		"f0e1d2c3b4a5968778695a4b3c2d1e0f0123456789abcdef0123456789abcdef  kite-v0.0.3-linux-arm64.rpm",
	}, "\n")

	tests := []struct {
		name     string
		sums     string
		goos     string
		goarch   string
		pkgFmt   string
		wantName string
		wantErr  error
	}{
		{name: "darwin arm64", sums: legacySums, goos: "darwin", goarch: "arm64", wantName: "kite-v0.0.2-alpha.5-darwin-arm64.dmg"},
		{name: "darwin amd64", sums: legacySums, goos: "darwin", goarch: "amd64", wantName: "kite-v0.0.2-alpha.5-darwin-amd64.dmg"},
		{name: "windows amd64", sums: legacySums, goos: "windows", goarch: "amd64", wantName: "kite-v0.0.2-alpha.5-windows-amd64-setup.exe"},
		{name: "windows arm64", sums: legacySums, goos: "windows", goarch: "arm64", wantName: "kite-v0.0.2-alpha.5-windows-arm64-setup.exe"},
		{name: "legacy linux amd64 deb", sums: legacySums, goos: "linux", goarch: "amd64", pkgFmt: "deb", wantName: "kite_0.0.2~alpha.5_amd64.deb"},
		{name: "legacy linux arm64 deb", sums: legacySums, goos: "linux", goarch: "arm64", pkgFmt: "deb", wantName: "kite_0.0.2~alpha.5_arm64.deb"},
		{name: "v0.0.3 linux amd64 deb", sums: v003Sums, goos: "linux", goarch: "amd64", pkgFmt: "deb", wantName: "kite-v0.0.3-linux-amd64.deb"},
		{name: "v0.0.3 linux amd64 rpm", sums: v003Sums, goos: "linux", goarch: "amd64", pkgFmt: "rpm", wantName: "kite-v0.0.3-linux-amd64.rpm"},
		{name: "v0.0.3 linux arm64 deb", sums: v003Sums, goos: "linux", goarch: "arm64", pkgFmt: "deb", wantName: "kite-v0.0.3-linux-arm64.deb"},
		{name: "v0.0.3 linux arm64 rpm", sums: v003Sums, goos: "linux", goarch: "arm64", pkgFmt: "rpm", wantName: "kite-v0.0.3-linux-arm64.rpm"},
		{name: "unsupported platform", sums: legacySums, goos: "freebsd", goarch: "amd64", wantErr: ErrUnsupportedOS},
		{name: "missing platform asset", sums: "13f828dbd2266e6c9429ca76d99c4bf3c13adaca73d5b1ae31903f246808cd63  other.dmg\n", goos: "darwin", goarch: "arm64", wantErr: ErrReleaseAssetNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotName, err := selectAssetFromChecksums([]byte(tc.sums), tc.goos, tc.goarch, tc.pkgFmt)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("selectAssetFromChecksums() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectAssetFromChecksums() unexpected error: %v", err)
			}
			if gotName != tc.wantName {
				t.Fatalf("selectAssetFromChecksums() = %q, want %q", gotName, tc.wantName)
			}
		})
	}
}

func TestDetectLinuxPackageFormat(t *testing.T) {
	t.Parallel()

	errNotFound := errors.New("not found")
	tests := []struct {
		name  string
		bins  map[string]bool
		want  string
	}{
		{name: "rpm only (fedora)", bins: map[string]bool{"rpm": true}, want: "rpm"},
		{name: "dpkg only (ubuntu/debian)", bins: map[string]bool{"dpkg": true}, want: "deb"},
		{name: "both dpkg and rpm prefers deb", bins: map[string]bool{"dpkg": true, "rpm": true}, want: "deb"},
		{name: "neither defaults to deb", bins: map[string]bool{}, want: "deb"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := detectLinuxPackageFormat(func(file string) (string, error) {
				if tc.bins[file] {
					return "/usr/bin/" + file, nil
				}
				return "", errNotFound
			})
			if got != tc.want {
				t.Fatalf("detectLinuxPackageFormat() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMatchAssetNameAndExpectedName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		asset    string
		goos     string
		goarch   string
		pkgFmt   string
		wantName string
		wantHit  bool
	}{
		{
			name:     "linux amd64 deb",
			asset:    "kite-v0.0.3-linux-amd64.deb",
			goos:     "linux",
			goarch:   "amd64",
			pkgFmt:   "deb",
			wantName: "kite-v0.0.3-linux-amd64.deb",
			wantHit:  true,
		},
		{
			name:     "linux amd64 rpm",
			asset:    "kite-v0.0.3-linux-amd64.rpm",
			goos:     "linux",
			goarch:   "amd64",
			pkgFmt:   "rpm",
			wantName: "kite-v0.0.3-linux-amd64.rpm",
			wantHit:  true,
		},
		{
			name:     "linux arm64 deb",
			asset:    "kite-v0.0.3-linux-arm64.deb",
			goos:     "linux",
			goarch:   "arm64",
			pkgFmt:   "deb",
			wantName: "kite-v0.0.3-linux-arm64.deb",
			wantHit:  true,
		},
		{
			name:     "linux arm64 rpm",
			asset:    "kite-v0.0.3-linux-arm64.rpm",
			goos:     "linux",
			goarch:   "arm64",
			pkgFmt:   "rpm",
			wantName: "kite-v0.0.3-linux-arm64.rpm",
			wantHit:  true,
		},
		{
			name:     "rpm does not match deb format",
			asset:    "kite-v0.0.3-linux-amd64.rpm",
			goos:     "linux",
			goarch:   "amd64",
			pkgFmt:   "deb",
			wantName: "kite-v0.0.3-linux-amd64.deb",
			wantHit:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := matchAssetName(tc.asset, tc.goos, tc.goarch, tc.pkgFmt); got != tc.wantHit {
				t.Fatalf("matchAssetName(%q) = %v, want %v", tc.asset, got, tc.wantHit)
			}
			gotName, ok := expectedReleaseAssetName("v0.0.3", tc.goos, tc.goarch, tc.pkgFmt)
			if !ok || gotName != tc.wantName {
				t.Fatalf("expectedReleaseAssetName() = (%q, %v), want (%q, true)", gotName, ok, tc.wantName)
			}
		})
	}
}

func TestCheckUpdateAlpha3DetectsAlpha5(t *testing.T) {
	t.Parallel()

	var gotUA string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
		_, _ = w.Write([]byte(buildAtomFeedXML("https://github.com/rayz2099/kite", "v0.0.2-alpha.5", "v0.0.2-alpha.4", "v0.0.2-alpha.3")))
	}))
	t.Cleanup(srv.Close)

	store, err := profile.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	svc, err := NewKiteService(Config{
		IPCClient:    ipc.NewClient("/tmp/unused-kite-alpha3-alpha5.sock"),
		Store:        store,
		Version:      "0.0.2-alpha.3",
		UpdateAPIURL: srv.URL + "/releases.atom",
		Desktop:      &fakeDesktopRuntime{},
	})
	if err != nil {
		t.Fatalf("NewKiteService: %v", err)
	}

	info, err := svc.CheckUpdate(context.Background(), false)
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !info.HasUpdate {
		t.Fatalf("expected HasUpdate=true for 0.0.2-alpha.3 -> v0.0.2-alpha.5, got %+v", info)
	}
	if info.CurrentVersion != "0.0.2-alpha.3" || info.LatestVersion != "0.0.2-alpha.5" {
		t.Fatalf("unexpected versions in UpdateInfo: %+v", info)
	}
	if info.ReleaseURL != "https://github.com/rayz2099/kite/releases/tag/v0.0.2-alpha.5" {
		t.Fatalf("ReleaseURL = %q", info.ReleaseURL)
	}
	if info.ChecksumURL != "https://github.com/rayz2099/kite/releases/download/v0.0.2-alpha.5/SHA256SUMS.txt" {
		t.Fatalf("ChecksumURL = %q", info.ChecksumURL)
	}
	if gotUA != "Kite/0.0.2-alpha.3" {
		t.Fatalf("User-Agent = %q, want Kite/0.0.2-alpha.3", gotUA)
	}
}

func TestVerifySHA256(t *testing.T) {
	t.Parallel()

	payload := []byte("kite-installer-binary-payload-v0.0.2-alpha.4")
	sumBytes := sha256.Sum256(payload)
	validHex := hex.EncodeToString(sumBytes[:])
	wrongHex := "0000000000000000000000000000000000000000000000000000000000000000"

	tests := []struct {
		name      string
		assetName string
		sums      string
		wantErr   error
	}{
		{
			name:      "valid standard sha256sum line",
			assetName: "kite-0.0.2-alpha.4-darwin-arm64.dmg",
			sums:      fmt.Sprintf("%s  kite-0.0.2-alpha.4-darwin-arm64.dmg\n", validHex),
		},
		{
			name:      "valid binary marker with comments and uppercase hex",
			assetName: "kite-0.0.2-alpha.4-windows-amd64-setup.exe",
			sums:      fmt.Sprintf("# Kite checksums\n\n%s *./kite-0.0.2-alpha.4-windows-amd64-setup.exe\n", validHex),
		},
		{
			name:      "digest mismatch returns explicit error",
			assetName: "kite-0.0.2-alpha.4-darwin-arm64.dmg",
			sums:      fmt.Sprintf("%s  kite-0.0.2-alpha.4-darwin-arm64.dmg\n", wrongHex),
			wantErr:   ErrChecksumMismatch,
		},
		{
			name:      "missing filename returns explicit error",
			assetName: "kite-0.0.2-alpha.4-darwin-arm64.dmg",
			sums:      fmt.Sprintf("%s  other-file.dmg\n", validHex),
			wantErr:   ErrChecksumNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			filePath := filepath.Join(t.TempDir(), tc.assetName)
			if err := os.WriteFile(filePath, payload, 0o600); err != nil {
				t.Fatalf("write payload file: %v", err)
			}

			err := verifySHA256(filePath, tc.assetName, []byte(tc.sums))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("verifySHA256() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("verifySHA256() unexpected error: %v", err)
			}
		})
	}
}

func TestKiteServiceInstallUpdate(t *testing.T) {
	t.Parallel()

	suffixes, ok := releaseAssetSuffixes(runtime.GOOS, runtime.GOARCH, currentLinuxPackageFormat())
	if !ok {
		t.Skipf("unsupported test platform %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	assetName := "kite-0.0.2-alpha.4" + suffixes[0]
	installerPayload := []byte("fake-kite-installer-bytes-for-e2e-verification")
	sumBytes := sha256.Sum256(installerPayload)
	validHex := hex.EncodeToString(sumBytes[:])

	t.Run("happy path downloads verifies invokes installer and quits", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/releases.atom":
				w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
				_, _ = w.Write([]byte(buildAtomFeedXML(srv.URL, "v0.0.2-alpha.4")))
			case "/releases/download/v0.0.2-alpha.4/" + githubAssetURLFilename(assetName):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(installerPayload)
			case "/releases/download/v0.0.2-alpha.4/SHA256SUMS.txt":
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "%s  %s\n", validHex, assetName)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		desktop := &fakeDesktopRuntime{}
		var appliedInstaller string
		var appliedPayload []byte

		svc, err := NewKiteService(Config{
			IPCClient:        ipc.NewClient("/tmp/unused-kite-install-ok.sock"),
			Store:            store,
			Version:          "0.0.2-alpha.3",
			UpdateAPIURL:     srv.URL + "/releases.atom",
			UpdateHTTPClient: srv.Client(),
			Desktop:          desktop,
			ApplyUpdateFn: func(_ context.Context, installerPath, _ string) error {
				appliedInstaller = installerPath
				data, readErr := os.ReadFile(installerPath)
				if readErr != nil {
					return readErr
				}
				appliedPayload = data
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}
		t.Cleanup(func() {
			if appliedInstaller != "" {
				_ = os.RemoveAll(filepath.Dir(appliedInstaller))
			}
		})

		if err := svc.InstallUpdate(context.Background(), false); err != nil {
			t.Fatalf("InstallUpdate() unexpected error: %v", err)
		}
		if appliedInstaller == "" || filepath.Base(appliedInstaller) != assetName {
			t.Fatalf("appliedInstaller = %q, want base %q", appliedInstaller, assetName)
		}
		if !bytes.Equal(appliedPayload, installerPayload) {
			t.Fatalf("downloaded payload mismatch: got %q, want %q", appliedPayload, installerPayload)
		}
		if desktop.quitCalls != 1 {
			t.Fatalf("desktop.quitCalls = %d, want 1", desktop.quitCalls)
		}
	})

	t.Run("checksum mismatch aborts install and does not quit", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/releases.atom":
				w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
				_, _ = w.Write([]byte(buildAtomFeedXML(srv.URL, "v0.0.2-alpha.4")))
			case "/releases/download/v0.0.2-alpha.4/" + githubAssetURLFilename(assetName):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(installerPayload)
			case "/releases/download/v0.0.2-alpha.4/SHA256SUMS.txt":
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  %s\n", assetName)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		desktop := &fakeDesktopRuntime{}
		applyCalled := false

		svc, err := NewKiteService(Config{
			IPCClient:        ipc.NewClient("/tmp/unused-kite-install-bad.sock"),
			Store:            store,
			Version:          "0.0.2-alpha.3",
			UpdateAPIURL:     srv.URL + "/releases.atom",
			UpdateHTTPClient: srv.Client(),
			Desktop:          desktop,
			ApplyUpdateFn: func(_ context.Context, _, _ string) error {
				applyCalled = true
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}

		err = svc.InstallUpdate(context.Background(), false)
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("InstallUpdate() err = %v, want %v", err, ErrChecksumMismatch)
		}
		if applyCalled {
			t.Fatalf("ApplyUpdateFn must not be called on checksum mismatch")
		}
		if desktop.quitCalls != 0 {
			t.Fatalf("desktop.quitCalls = %d, want 0", desktop.quitCalls)
		}
	})

	t.Run("no update available returns ErrNoUpdateAvailable", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
			_, _ = w.Write([]byte(buildAtomFeedXML(srv.URL, "v0.0.2-alpha.4")))
		}))
		t.Cleanup(srv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		svc, err := NewKiteService(Config{
			IPCClient:    ipc.NewClient("/tmp/unused-kite-install-noop.sock"),
			Store:        store,
			Version:      "0.0.2-alpha.4",
			UpdateAPIURL: srv.URL,
			Desktop:      &fakeDesktopRuntime{},
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}

		if err := svc.InstallUpdate(context.Background(), false); !errors.Is(err, ErrNoUpdateAvailable) {
			t.Fatalf("InstallUpdate() err = %v, want %v", err, ErrNoUpdateAvailable)
		}
	})
}

func TestAutoCheckUpdateSettingsAndCaching(t *testing.T) {
	t.Parallel()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
		_, _ = w.Write([]byte(buildAtomFeedXML("https://github.com/rayz2099/kite", "v0.0.2-alpha.6")))
	}))
	t.Cleanup(srv.Close)

	store, err := profile.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	svc, err := NewKiteService(Config{
		IPCClient:    ipc.NewClient("/tmp/unused-kite-sched-test.sock"),
		Store:        store,
		Version:      "0.0.2-alpha.5",
		UpdateAPIURL: srv.URL,
		Desktop:      &fakeDesktopRuntime{},
	})
	if err != nil {
		t.Fatalf("NewKiteService: %v", err)
	}

	ctx := context.Background()

	// 1. 默认设置应为 AutoCheckUpdate=true、UpdateIntervalHours=6，且首次未检查前 LatestUpdate 为 nil。
	settings, err := svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if !settings.AutoCheckUpdate || settings.UpdateIntervalHours != profile.DefaultUpdateIntervalHours {
		t.Fatalf("defaults = (AutoCheckUpdate=%v, UpdateIntervalHours=%d), want (true, %d)",
			settings.AutoCheckUpdate, settings.UpdateIntervalHours, profile.DefaultUpdateIntervalHours)
	}
	stBefore, err := svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(before): %v", err)
	}
	if stBefore.LatestUpdate != nil {
		t.Fatalf("expected LatestUpdate=nil before check, got %+v", stBefore.LatestUpdate)
	}

	// 2. 非法间隔（非 1/6/12/24）必须被拒绝。
	invalidInterval := 5
	if _, err := svc.UpdateSettings(ctx, UpdateSettingsRequest{UpdateIntervalHours: &invalidInterval}); !errors.Is(err, profile.ErrInvalidUpdateInterval) {
		t.Fatalf("UpdateSettings(invalid interval) err = %v, want %v", err, profile.ErrInvalidUpdateInterval)
	}

	// 3. 合法更新持久化并生效。
	autoOff := false
	interval12 := 12
	updated, err := svc.UpdateSettings(ctx, UpdateSettingsRequest{
		AutoCheckUpdate:     &autoOff,
		UpdateIntervalHours: &interval12,
	})
	if err != nil {
		t.Fatalf("UpdateSettings(valid): %v", err)
	}
	if updated.AutoCheckUpdate || updated.UpdateIntervalHours != 12 {
		t.Fatalf("updated = (AutoCheckUpdate=%v, UpdateIntervalHours=%d), want (false, 12)",
			updated.AutoCheckUpdate, updated.UpdateIntervalHours)
	}

	// AutoCheckUpdate=false 时定时检查应直接跳过，不刷新缓存。
	svc.runScheduledUpdateCheck(ctx)
	stSkipped, err := svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(skipped): %v", err)
	}
	if stSkipped.LatestUpdate != nil {
		t.Fatalf("expected LatestUpdate=nil when AutoCheckUpdate=false, got %+v", stSkipped.LatestUpdate)
	}

	// 4. 重新开启后执行定时检查，AppState.LatestUpdate 应命中缓存。
	autoOn := true
	if _, err := svc.UpdateSettings(ctx, UpdateSettingsRequest{AutoCheckUpdate: &autoOn}); err != nil {
		t.Fatalf("UpdateSettings(autoOn): %v", err)
	}
	svc.runScheduledUpdateCheck(ctx)
	stAfter, err := svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(after): %v", err)
	}
	if stAfter.LatestUpdate == nil || !stAfter.LatestUpdate.HasUpdate || stAfter.LatestUpdate.LatestVersion != "0.0.2-alpha.6" {
		t.Fatalf("unexpected cached LatestUpdate: %+v", stAfter.LatestUpdate)
	}
}

func TestParseLatestAtomReleaseIgnoresNonSemverTags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		tags      []string
		wantFound bool
		wantTag   string
	}{
		{
			name:      "rulesets-latest mixed with semver releases",
			tags:      []string{"rulesets-latest", "v0.0.2-alpha.5", "v0.0.2-alpha.4"},
			wantFound: true,
			wantTag:   "v0.0.2-alpha.5",
		},
		{
			name:      "only non-semver rolling tags",
			tags:      []string{"rulesets-latest", "nightly"},
			wantFound: false,
			wantTag:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			feed := buildAtomFeedXML("https://github.com/rayz2099/kite", tc.tags...)
			rel, found, err := parseLatestAtomRelease([]byte(feed))
			if err != nil {
				t.Fatalf("parseLatestAtomRelease: %v", err)
			}
			if found != tc.wantFound {
				t.Fatalf("found = %v, want %v (rel=%+v)", found, tc.wantFound, rel)
			}
			if rel.tag != tc.wantTag {
				t.Fatalf("rel.tag = %q, want %q", rel.tag, tc.wantTag)
			}
		})
	}
}

func TestInstallUpdateRecreatesMissingTempDir(t *testing.T) {
	suffixes, ok := releaseAssetSuffixes(runtime.GOOS, runtime.GOARCH, currentLinuxPackageFormat())
	if !ok {
		t.Skipf("unsupported test platform %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	assetName := "kite-0.0.2-alpha.4" + suffixes[0]
	installerPayload := []byte("fake-kite-installer-bytes-missing-tmpdir")
	sumBytes := sha256.Sum256(installerPayload)
	validHex := hex.EncodeToString(sumBytes[:])

	missingTmp := filepath.Join(t.TempDir(), "kite-deleted-tmpdir")
	t.Setenv("TMPDIR", missingTmp)
	t.Setenv("TEMP", missingTmp)
	t.Setenv("TMP", missingTmp)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases.atom":
			w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
			_, _ = w.Write([]byte(buildAtomFeedXML(srv.URL, "v0.0.2-alpha.4")))
		case "/releases/download/v0.0.2-alpha.4/" + githubAssetURLFilename(assetName):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(installerPayload)
		case "/releases/download/v0.0.2-alpha.4/SHA256SUMS.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "%s  %s\n", validHex, assetName)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	store, err := profile.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	desktop := &fakeDesktopRuntime{}
	var appliedInstaller string

	svc, err := NewKiteService(Config{
		IPCClient:        ipc.NewClient("/tmp/unused-kite-install-missing-tmp.sock"),
		Store:            store,
		Version:          "0.0.2-alpha.3",
		UpdateAPIURL:     srv.URL + "/releases.atom",
		UpdateHTTPClient: srv.Client(),
		Desktop:          desktop,
		ApplyUpdateFn: func(_ context.Context, installerPath, _ string) error {
			appliedInstaller = installerPath
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewKiteService: %v", err)
	}
	t.Cleanup(func() {
		if appliedInstaller != "" {
			_ = os.RemoveAll(filepath.Dir(appliedInstaller))
		}
	})

	if err := svc.InstallUpdate(context.Background(), false); err != nil {
		t.Fatalf("InstallUpdate() with missing temp dir failed: %v", err)
	}
	if appliedInstaller == "" {
		t.Fatalf("expected ApplyUpdateFn to be called")
	}
}
