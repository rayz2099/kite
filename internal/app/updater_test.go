package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/profile"
)

func TestSelectReleaseAsset(t *testing.T) {
	t.Parallel()

	sampleAssets := []githubAsset{
		{Name: "kite-0.0.2-alpha.4-darwin-arm64.dmg", BrowserDownloadURL: "https://example.invalid/darwin-arm64.dmg", Size: 1001},
		{Name: "kite-0.0.2-alpha.4-darwin-amd64.dmg", BrowserDownloadURL: "https://example.invalid/darwin-amd64.dmg", Size: 1002},
		{Name: "kite-0.0.2-alpha.4-windows-amd64-setup.exe", BrowserDownloadURL: "https://example.invalid/win-amd64.exe", Size: 1003},
		{Name: "kite-0.0.2-alpha.4-windows-arm64-setup.exe", BrowserDownloadURL: "https://example.invalid/win-arm64.exe", Size: 1004},
		{Name: "kite_0.0.2-alpha.4_amd64.deb", BrowserDownloadURL: "https://example.invalid/linux-amd64.deb", Size: 1005},
		{Name: "kite_0.0.2-alpha.4_arm64.deb", BrowserDownloadURL: "https://example.invalid/linux-arm64.deb", Size: 1006},
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.invalid/SHA256SUMS.txt", Size: 512},
	}

	tests := []struct {
		name        string
		assets      []githubAsset
		goos        string
		goarch      string
		wantName    string
		wantURL     string
		wantSumURL  string
		wantErr     error
	}{
		{
			name:       "darwin arm64",
			assets:     sampleAssets,
			goos:       "darwin",
			goarch:     "arm64",
			wantName:   "kite-0.0.2-alpha.4-darwin-arm64.dmg",
			wantURL:    "https://example.invalid/darwin-arm64.dmg",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:       "darwin amd64",
			assets:     sampleAssets,
			goos:       "darwin",
			goarch:     "amd64",
			wantName:   "kite-0.0.2-alpha.4-darwin-amd64.dmg",
			wantURL:    "https://example.invalid/darwin-amd64.dmg",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:       "windows amd64",
			assets:     sampleAssets,
			goos:       "windows",
			goarch:     "amd64",
			wantName:   "kite-0.0.2-alpha.4-windows-amd64-setup.exe",
			wantURL:    "https://example.invalid/win-amd64.exe",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:       "windows arm64",
			assets:     sampleAssets,
			goos:       "windows",
			goarch:     "arm64",
			wantName:   "kite-0.0.2-alpha.4-windows-arm64-setup.exe",
			wantURL:    "https://example.invalid/win-arm64.exe",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:       "linux amd64",
			assets:     sampleAssets,
			goos:       "linux",
			goarch:     "amd64",
			wantName:   "kite_0.0.2-alpha.4_amd64.deb",
			wantURL:    "https://example.invalid/linux-amd64.deb",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:       "linux arm64",
			assets:     sampleAssets,
			goos:       "linux",
			goarch:     "arm64",
			wantName:   "kite_0.0.2-alpha.4_arm64.deb",
			wantURL:    "https://example.invalid/linux-arm64.deb",
			wantSumURL: "https://example.invalid/SHA256SUMS.txt",
		},
		{
			name:    "unsupported platform",
			assets:  sampleAssets,
			goos:    "freebsd",
			goarch:  "amd64",
			wantErr: ErrUnsupportedOS,
		},
		{
			name: "missing platform asset",
			assets: []githubAsset{
				{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.invalid/SHA256SUMS.txt"},
			},
			goos:    "darwin",
			goarch:  "arm64",
			wantErr: ErrReleaseAssetNotFound,
		},
		{
			name: "missing checksum manifest",
			assets: []githubAsset{
				{Name: "kite-0.0.2-alpha.4-darwin-arm64.dmg", BrowserDownloadURL: "https://example.invalid/darwin-arm64.dmg"},
			},
			goos:    "darwin",
			goarch:  "arm64",
			wantErr: ErrChecksumNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotAsset, gotSumURL, err := selectReleaseAsset(tc.assets, tc.goos, tc.goarch)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("selectReleaseAsset() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectReleaseAsset() unexpected error: %v", err)
			}
			if gotAsset.Name != tc.wantName || gotAsset.BrowserDownloadURL != tc.wantURL {
				t.Fatalf("selectReleaseAsset() asset = %+v, want name=%q url=%q", gotAsset, tc.wantName, tc.wantURL)
			}
			if gotSumURL != tc.wantSumURL {
				t.Fatalf("selectReleaseAsset() checksumURL = %q, want %q", gotSumURL, tc.wantSumURL)
			}
		})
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

	suffix, ok := releaseAssetSuffix(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Skipf("unsupported test platform %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	assetName := "kite-0.0.2-alpha.4" + suffix
	installerPayload := []byte("fake-kite-installer-bytes-for-e2e-verification")
	sumBytes := sha256.Sum256(installerPayload)
	validHex := hex.EncodeToString(sumBytes[:])

	t.Run("happy path downloads verifies invokes installer and quits", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/releases":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{
						"tag_name":     "v0.0.2-alpha.4",
						"html_url":     "https://github.com/rayz2099/kite/releases/tag/v0.0.2-alpha.4",
						"published_at": "2026-12-04T12:00:00Z",
						"body":         "Auto updater release",
						"draft":        false,
						"prerelease":   true,
						"assets": []map[string]any{
							{
								"name":                 assetName,
								"browser_download_url": srv.URL + "/assets/" + assetName,
								"size":                 len(installerPayload),
							},
							{
								"name":                 "SHA256SUMS.txt",
								"browser_download_url": srv.URL + "/assets/SHA256SUMS.txt",
								"size":                 128,
							},
						},
					},
				})
			case "/assets/" + assetName:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(installerPayload)
			case "/assets/SHA256SUMS.txt":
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
			UpdateAPIURL:     srv.URL + "/releases",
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
			case "/releases":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{
						"tag_name":   "v0.0.2-alpha.4",
						"html_url":   "https://github.com/rayz2099/kite/releases/tag/v0.0.2-alpha.4",
						"draft":      false,
						"prerelease": true,
						"assets": []map[string]any{
							{
								"name":                 assetName,
								"browser_download_url": srv.URL + "/assets/" + assetName,
								"size":                 len(installerPayload),
							},
							{
								"name":                 "SHA256SUMS.txt",
								"browser_download_url": srv.URL + "/assets/SHA256SUMS.txt",
								"size":                 128,
							},
						},
					},
				})
			case "/assets/" + assetName:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(installerPayload)
			case "/assets/SHA256SUMS.txt":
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
			UpdateAPIURL:     srv.URL + "/releases",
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

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name": "v0.0.2-alpha.4",
					"draft":    false,
				},
			})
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
