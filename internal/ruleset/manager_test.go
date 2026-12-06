package ruleset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubFetcher 用于单测中模拟远程规则集下载与代理透传，不触发真实网络请求。
type stubFetcher struct {
	mu       sync.Mutex
	payloads map[string][]byte
	errs     map[string]error
	calls    []fetchCall
}

type fetchCall struct {
	url      string
	proxyURL string
}

func (s *stubFetcher) FetchWithProxy(_ context.Context, rawURL, proxyURL string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = append(s.calls, fetchCall{url: rawURL, proxyURL: proxyURL})
	if err, ok := s.errs[rawURL]; ok {
		return nil, err
	}
	if data, ok := s.payloads[rawURL]; ok {
		return data, nil
	}
	return nil, errors.New("unexpected url: " + rawURL)
}

func (s *stubFetcher) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *stubFetcher) recordedCalls() []fetchCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]fetchCall, len(s.calls))
	copy(out, s.calls)
	return out
}

func TestNewManagerDefaultAndReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mgr, err := NewManager(dir, &stubFetcher{}, nil)
	if err != nil {
		t.Fatalf("NewManager returned error: %v", err)
	}

	cfg := mgr.Config()
	if !cfg.AutoSync {
		t.Fatalf("expected AutoSync=true by default")
	}
	if cfg.SyncIntervalHours != DefaultSyncIntervalHours {
		t.Fatalf("expected SyncIntervalHours=%d, got %d", DefaultSyncIntervalHours, cfg.SyncIntervalHours)
	}
	if cfg.UseProxy {
		t.Fatalf("expected UseProxy=false by default")
	}
	if cfg.UpstreamBaseURL != DefaultUpstreamBaseURL {
		t.Fatalf("expected UpstreamBaseURL=%q, got %q", DefaultUpstreamBaseURL, cfg.UpstreamBaseURL)
	}

	updated := Config{
		AutoSync:          false,
		SyncIntervalHours: 12,
		UseProxy:          true,
		UpstreamBaseURL:   "https://mirror.example.com/rulesets/",
		Custom: []CustomRuleSet{
			{
				Tag:        "my-direct",
				Name:       "My Direct",
				SourceKind: SourceKindURL,
				Source:     "https://mirror.example.com/custom.srs",
				Format:     FormatBinary,
				Action:     ActionDirect,
				Enabled:    true,
			},
		},
	}
	if err := mgr.SaveConfig(updated); err != nil {
		t.Fatalf("SaveConfig returned error: %v", err)
	}

	reloaded, err := NewManager(dir, &stubFetcher{}, nil)
	if err != nil {
		t.Fatalf("reload NewManager returned error: %v", err)
	}
	got := reloaded.Config()
	if got.AutoSync != false || got.SyncIntervalHours != 12 || !got.UseProxy {
		t.Fatalf("unexpected reloaded config: %+v", got)
	}
	if got.UpstreamBaseURL != "https://mirror.example.com/rulesets" {
		t.Fatalf("expected trimmed UpstreamBaseURL, got %q", got.UpstreamBaseURL)
	}
	if len(got.Custom) != 1 || got.Custom[0].Tag != "my-direct" {
		t.Fatalf("unexpected reloaded custom rulesets: %+v", got.Custom)
	}
}

func TestSaveConfigValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		cfg     Config
		wantErr error
	}{
		{
			name: "allowed_interval_6",
			cfg: Config{
				AutoSync:          true,
				SyncIntervalHours: 6,
				UpstreamBaseURL:   DefaultUpstreamBaseURL,
			},
			wantErr: nil,
		},
		{
			name: "allowed_interval_168",
			cfg: Config{
				AutoSync:          true,
				SyncIntervalHours: 168,
				UpstreamBaseURL:   DefaultUpstreamBaseURL,
			},
			wantErr: nil,
		},
		{
			name: "invalid_interval",
			cfg: Config{
				AutoSync:          true,
				SyncIntervalHours: 48,
				UpstreamBaseURL:   DefaultUpstreamBaseURL,
			},
			wantErr: ErrInvalidInterval,
		},
		{
			name: "invalid_upstream_url",
			cfg: Config{
				AutoSync:          true,
				SyncIntervalHours: 24,
				UpstreamBaseURL:   "ftp://example.com/rules",
			},
			wantErr: ErrInvalidUpstreamURL,
		},
		{
			name: "reserved_builtin_tag",
			cfg: Config{
				AutoSync:          true,
				SyncIntervalHours: 24,
				UpstreamBaseURL:   DefaultUpstreamBaseURL,
				Custom: []CustomRuleSet{
					{
						Tag:        "geoip-cn",
						SourceKind: SourceKindURL,
						Source:     "https://example.com/a.srs",
						Format:     FormatBinary,
						Action:     ActionDirect,
						Enabled:    true,
					},
				},
			},
			wantErr: ErrBuiltinTagReserved,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mgr, err := NewManager(t.TempDir(), &stubFetcher{}, nil)
			if err != nil {
				t.Fatalf("NewManager failed: %v", err)
			}
			err = mgr.SaveConfig(tc.cfg)
			if tc.wantErr == nil && err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestAddAndDeleteCustom(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mgr, err := NewManager(dir, &stubFetcher{}, nil)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	custom := CustomRuleSet{
		Tag:        "corp-rules",
		Name:       "Corp Rules",
		SourceKind: SourceKindURL,
		Source:     "https://example.com/corp.srs",
		Format:     FormatBinary,
		Action:     ActionProxy,
		Enabled:    true,
	}
	if err := mgr.AddCustom(custom); err != nil {
		t.Fatalf("AddCustom failed: %v", err)
	}
	if err := mgr.AddCustom(custom); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on duplicate, got %v", err)
	}

	cachePath := filepath.Join(dir, cacheDirName, "custom-corp-rules.srs")
	if err := os.WriteFile(cachePath, []byte("srs-data"), 0o644); err != nil {
		t.Fatalf("write fake cache failed: %v", err)
	}

	if err := mgr.DeleteCustom("geoip-cn"); !errors.Is(err, ErrBuiltinTagReserved) {
		t.Fatalf("expected ErrBuiltinTagReserved, got %v", err)
	}
	if err := mgr.DeleteCustom("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := mgr.DeleteCustom("corp-rules"); err != nil {
		t.Fatalf("DeleteCustom failed: %v", err)
	}
	if _, statErr := os.Stat(cachePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected cached custom file removed, stat err=%v", statErr)
	}
}

func TestSyncAllAndListStatus(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	baseURL := "https://mirror.example.com/rulesets-latest"
	customURL := "https://mirror.example.com/custom-proxy.json"

	fetcher := &stubFetcher{
		payloads: map[string][]byte{
			baseURL + "/geoip-cn.srs":               []byte("geoip-binary"),
			baseURL + "/geosite-geolocation-cn.srs": []byte("geosite-binary"),
			baseURL + "/adblock_reject.srs":         []byte("adblock-binary"),
			baseURL + "/chrome-doh.json":            []byte(`{"version":2}`),
			customURL:                               []byte(`{"version":2,"rules":[]}`),
		},
	}

	mgr, err := NewManager(dir, fetcher, nil)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	localFile := filepath.Join(dir, "local-custom.json")
	if err := os.WriteFile(localFile, []byte(`{"version":2}`), 0o644); err != nil {
		t.Fatalf("write local file failed: %v", err)
	}

	cfg := DefaultConfig()
	cfg.UpstreamBaseURL = baseURL
	cfg.Custom = []CustomRuleSet{
		{
			Tag:        "custom-remote",
			Name:       "Custom Remote",
			SourceKind: SourceKindURL,
			Source:     customURL,
			Format:     FormatSource,
			Action:     ActionProxy,
			Enabled:    true,
		},
		{
			Tag:        "custom-disabled",
			Name:       "Custom Disabled",
			SourceKind: SourceKindURL,
			Source:     "https://mirror.example.com/disabled.srs",
			Format:     FormatBinary,
			Action:     ActionReject,
			Enabled:    false,
		},
		{
			Tag:        "custom-local",
			Name:       "Custom Local",
			SourceKind: SourceKindFile,
			Source:     localFile,
			Format:     FormatSource,
			Action:     ActionDirect,
			Enabled:    true,
		},
	}
	if err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	ctx := context.Background()
	res, err := mgr.SyncAll(ctx, "http://127.0.0.1:1088")
	if err != nil {
		t.Fatalf("SyncAll failed: %v", err)
	}
	if res.Succeeded != 5 || res.Failed != 0 {
		t.Fatalf("expected 5 succeeded / 0 failed, got %d / %d", res.Succeeded, res.Failed)
	}

	calls := fetcher.recordedCalls()
	if len(calls) != 5 {
		t.Fatalf("expected 5 fetch calls, got %d", len(calls))
	}
	for _, call := range calls {
		if call.proxyURL != "http://127.0.0.1:1088" {
			t.Fatalf("expected proxyURL forwarded, got %q", call.proxyURL)
		}
	}

	statuses := mgr.ListStatus()
	if len(statuses) != 7 {
		t.Fatalf("expected 7 status items (4 builtin + 3 custom), got %d", len(statuses))
	}

	statusByTag := make(map[string]ItemStatus, len(statuses))
	for _, st := range statuses {
		statusByTag[st.Tag] = st
	}
	if !statusByTag["geoip-cn"].Cached || statusByTag["geoip-cn"].SizeBytes != int64(len("geoip-binary")) {
		t.Fatalf("unexpected geoip-cn status: %+v", statusByTag["geoip-cn"])
	}
	if statusByTag["geoip-cn"].UpdatedAt.IsZero() {
		t.Fatalf("expected non-zero UpdatedAt for geoip-cn")
	}
	if !statusByTag["custom-remote"].Cached {
		t.Fatalf("expected custom-remote cached")
	}
	if statusByTag["custom-disabled"].Cached {
		t.Fatalf("expected custom-disabled not cached")
	}
	if !statusByTag["custom-local"].Cached || statusByTag["custom-local"].LocalPath != localFile {
		t.Fatalf("unexpected custom-local status: %+v", statusByTag["custom-local"])
	}
}

func TestSyncAllFailureModes(t *testing.T) {
	t.Parallel()

	t.Run("all_fail_returns_sentinel_error", func(t *testing.T) {
		t.Parallel()
		fetcher := &stubFetcher{
			errs: map[string]error{
				DefaultUpstreamBaseURL + "/geoip-cn.srs":               errors.New("timeout"),
				DefaultUpstreamBaseURL + "/geosite-geolocation-cn.srs": errors.New("timeout"),
				DefaultUpstreamBaseURL + "/adblock_reject.srs":         errors.New("timeout"),
				DefaultUpstreamBaseURL + "/chrome-doh.json":            errors.New("timeout"),
			},
		}
		mgr, err := NewManager(t.TempDir(), fetcher, nil)
		if err != nil {
			t.Fatalf("NewManager failed: %v", err)
		}
		res, syncErr := mgr.SyncAll(context.Background(), "")
		if !errors.Is(syncErr, ErrAllSyncFailed) {
			t.Fatalf("expected ErrAllSyncFailed, got %v", syncErr)
		}
		if res.Failed != 4 || res.Succeeded != 0 {
			t.Fatalf("expected 0 succeeded / 4 failed, got %d / %d", res.Succeeded, res.Failed)
		}
	})

	t.Run("empty_payload_rejected_partial_succeeds", func(t *testing.T) {
		t.Parallel()
		fetcher := &stubFetcher{
			payloads: map[string][]byte{
				DefaultUpstreamBaseURL + "/geoip-cn.srs":               []byte("ok"),
				DefaultUpstreamBaseURL + "/geosite-geolocation-cn.srs": {},
				DefaultUpstreamBaseURL + "/adblock_reject.srs":         []byte("ok2"),
				DefaultUpstreamBaseURL + "/chrome-doh.json":            []byte("ok3"),
			},
		}
		mgr, err := NewManager(t.TempDir(), fetcher, nil)
		if err != nil {
			t.Fatalf("NewManager failed: %v", err)
		}
		res, syncErr := mgr.SyncAll(context.Background(), "")
		if syncErr != nil {
			t.Fatalf("expected nil error on partial success, got %v", syncErr)
		}
		if res.Succeeded != 3 || res.Failed != 1 {
			t.Fatalf("expected 3 succeeded / 1 failed, got %d / %d", res.Succeeded, res.Failed)
		}
		if !strings.Contains(res.Items[1].Error, ErrEmptyPayload.Error()) {
			t.Fatalf("expected empty payload error on geosite-cn, got %q", res.Items[1].Error)
		}
	})
}

func TestSingBoxRuleSetsLocalVsRemote(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mgr, err := NewManager(dir, &stubFetcher{}, nil)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// 仅预先缓存 geoip-cn，geosite-cn 保持未缓存状态以验证 remote 回退。
	cachedPath := filepath.Join(dir, cacheDirName, "geoip-cn.srs")
	if err := os.WriteFile(cachedPath, []byte("cached-geoip"), 0o644); err != nil {
		t.Fatalf("write cached geoip failed: %v", err)
	}

	localCustomPath := filepath.Join(dir, "my-local.srs")
	if err := os.WriteFile(localCustomPath, []byte("local-srs"), 0o644); err != nil {
		t.Fatalf("write local custom failed: %v", err)
	}

	if err := mgr.AddCustom(CustomRuleSet{
		Tag:        "local-file",
		SourceKind: SourceKindFile,
		Source:     localCustomPath,
		Format:     FormatBinary,
		Action:     ActionDirect,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("AddCustom local-file failed: %v", err)
	}
	if err := mgr.AddCustom(CustomRuleSet{
		Tag:        "remote-uncached",
		SourceKind: SourceKindURL,
		Source:     "https://example.com/uncached.json",
		Format:     FormatSource,
		Action:     ActionProxy,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("AddCustom remote-uncached failed: %v", err)
	}
	if err := mgr.AddCustom(CustomRuleSet{
		Tag:        "disabled-custom",
		SourceKind: SourceKindURL,
		Source:     "https://example.com/disabled.json",
		Format:     FormatSource,
		Action:     ActionReject,
		Enabled:    false,
	}); err != nil {
		t.Fatalf("AddCustom disabled-custom failed: %v", err)
	}

	entries := mgr.SingBoxRuleSets([]string{"geoip-cn", "geosite-cn", "geoip-cn", "unknown-tag"})
	if len(entries) != 4 {
		t.Fatalf("expected 4 sing-box rule_set entries, got %d: %+v", len(entries), entries)
	}

	// 1. geoip-cn 已缓存 -> local
	if entries[0]["type"] != "local" || entries[0]["tag"] != "geoip-cn" || entries[0]["path"] != cachedPath {
		t.Fatalf("expected local entry for cached geoip-cn, got %+v", entries[0])
	}
	// 2. geosite-cn 未缓存 -> remote
	if entries[1]["type"] != "remote" || entries[1]["tag"] != "geosite-cn" {
		t.Fatalf("expected remote entry for uncached geosite-cn, got %+v", entries[1])
	}
	if entries[1]["download_detour"] != "direct-out" || entries[1]["update_interval"] != "1d" {
		t.Fatalf("expected download_detour=direct-out and update_interval=1d, got %+v", entries[1])
	}
	// 3. local-file -> local
	if entries[2]["type"] != "local" || entries[2]["tag"] != "local-file" || entries[2]["path"] != localCustomPath {
		t.Fatalf("expected local entry for custom file, got %+v", entries[2])
	}
	// 4. remote-uncached -> remote
	if entries[3]["type"] != "remote" || entries[3]["tag"] != "remote-uncached" {
		t.Fatalf("expected remote entry for uncached custom url, got %+v", entries[3])
	}
}

func TestSingBoxRuleSetsDownloadDetour(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		useProxy   bool
		wantDetour string
	}{
		{
			name:       "direct_when_use_proxy_false",
			useProxy:   false,
			wantDetour: "direct-out",
		},
		{
			name:       "proxy_when_use_proxy_true",
			useProxy:   true,
			wantDetour: "proxy-out",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mgr, err := NewManager(t.TempDir(), &stubFetcher{}, nil)
			if err != nil {
				t.Fatalf("NewManager failed: %v", err)
			}

			cfg := DefaultConfig()
			cfg.UseProxy = tc.useProxy
			cfg.Custom = []CustomRuleSet{
				{
					Tag:        "custom-remote",
					Name:       "Custom Remote",
					SourceKind: SourceKindURL,
					Source:     "https://example.com/custom.srs",
					Format:     FormatBinary,
					Action:     ActionProxy,
					Enabled:    true,
				},
			}
			if err := mgr.SaveConfig(cfg); err != nil {
				t.Fatalf("SaveConfig failed: %v", err)
			}

			entries := mgr.SingBoxRuleSets([]string{"geoip-cn"})
			if len(entries) != 2 {
				t.Fatalf("expected 2 remote entries, got %d: %+v", len(entries), entries)
			}
			for _, entry := range entries {
				if entry["type"] != "remote" {
					t.Fatalf("expected remote entry for %v, got %+v", entry["tag"], entry)
				}
				if got := entry["download_detour"]; got != tc.wantDetour {
					t.Fatalf("tag %v: expected download_detour=%q, got %v", entry["tag"], tc.wantDetour, got)
				}
			}
		})
	}
}

func TestSchedulerSyncAndClose(t *testing.T) {
	t.Parallel()

	fetcher := &stubFetcher{
		payloads: map[string][]byte{
			DefaultUpstreamBaseURL + "/geoip-cn.srs":               []byte("a"),
			DefaultUpstreamBaseURL + "/geosite-geolocation-cn.srs": []byte("b"),
			DefaultUpstreamBaseURL + "/adblock_reject.srs":         []byte("c"),
			DefaultUpstreamBaseURL + "/chrome-doh.json":            []byte("d"),
		},
	}

	mgr, err := NewManager(t.TempDir(), fetcher, nil)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	mgr.mu.Lock()
	mgr.tickOverride = 15 * time.Millisecond
	mgr.cfg.UseProxy = true
	mgr.mu.Unlock()

	var syncedCount atomic.Int32
	doneCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr.StartScheduler(ctx, func() string {
		return "http://127.0.0.1:7890"
	}, func() {
		if syncedCount.Add(1) == 1 {
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}
	})

	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for scheduled sync")
	}

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if syncedCount.Load() < 1 {
		t.Fatalf("expected at least 1 scheduled sync callback")
	}
	calls := fetcher.recordedCalls()
	if len(calls) == 0 || calls[0].proxyURL != "http://127.0.0.1:7890" {
		t.Fatalf("expected scheduler to forward proxyURL when UseProxy=true, calls=%+v", calls)
	}
}
