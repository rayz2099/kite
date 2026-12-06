package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

func TestKiteServiceActivity(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t, subscription.NewFetcher(nil))
	ctx := context.Background()

	// Core 未运行时返回零值快照且不报错。
	stoppedSnap, err := h.svc.Activity(ctx)
	if err != nil {
		t.Fatalf("Activity(stopped) error = %v", err)
	}
	if stoppedSnap.Running {
		t.Fatalf("Activity(stopped).Running = true, want false")
	}
	if stoppedSnap.Connections == nil || stoppedSnap.RecentConnections == nil || stoppedSnap.ByClient == nil || stoppedSnap.ByDomain == nil || stoppedSnap.ByPolicy == nil {
		t.Fatalf("Activity(stopped) slices must be non-nil")
	}

	h.handler.mu.Lock()
	h.handler.running = true
	h.handler.activity = ipc.ActivityResponse{
		Running:           true,
		UploadRate:        2048,
		DownloadRate:      8192,
		TotalUpload:       10000,
		TotalDownload:     50000,
		DirectBytes:       12000,
		ProxyBytes:        48000,
		ActiveConnections: 1,
		Connections: []ipc.ConnectionSummary{
			{
				ID:       "c-1",
				Host:     "api.github.com",
				Process:  "Kite",
				Rule:     "final",
				Outbound: "HK-01",
				Chain:    []string{"HK-01", "proxy"},
				Network:  "tcp",
				Upload:   1000,
				Download: 4000,
				Start:    "2026-12-04T12:00:00Z",
			},
		},
		RecentConnections: []ipc.ConnectionSummary{
			{
				ID:       "c-closed-1",
				Host:     "closed.example.com",
				Process:  "curl",
				Rule:     "domain_suffix=example.com => route(direct)",
				Outbound: "direct",
				Chain:    []string{"direct"},
				Network:  "tcp",
				Upload:   128,
				Download: 512,
				Start:    "2026-12-04T11:58:00Z",
			},
		},
		ByClient: []ipc.TrafficBucket{{Name: "Kite", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
		ByDomain: []ipc.TrafficBucket{{Name: "api.github.com", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
		ByPolicy: []ipc.TrafficBucket{{Name: "HK-01", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
	}
	h.handler.mu.Unlock()

	liveSnap, err := h.svc.Activity(ctx)
	if err != nil {
		t.Fatalf("Activity(running) error = %v", err)
	}
	if !liveSnap.Running || liveSnap.DownloadRate != 8192 || liveSnap.ProxyBytes != 48000 {
		t.Fatalf("unexpected live Activity snapshot: %+v", liveSnap)
	}
	if len(liveSnap.Connections) != 1 || liveSnap.Connections[0].Host != "api.github.com" {
		t.Fatalf("unexpected live Connections: %+v", liveSnap.Connections)
	}
	if len(liveSnap.RecentConnections) != 1 || liveSnap.RecentConnections[0].Host != "closed.example.com" {
		t.Fatalf("unexpected live RecentConnections: %+v", liveSnap.RecentConnections)
	}
}

func TestKiteServiceMatchRoute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		running   bool
		mockResp  ipc.RouteMatchResponse
		mockErr   error
		target    string
		port      uint16
		network   string
		wantErr   bool
		wantOut   string
		wantChain int
	}{
		{
			name:    "core not running returns error",
			running: false,
			target:  "example.com",
			port:    443,
			network: "tcp",
			wantErr: true,
		},
		{
			name:    "matched route maps response fields",
			running: true,
			target:  "https://api.github.com",
			port:    443,
			network: "tcp",
			mockResp: ipc.RouteMatchResponse{
				Target:      "https://api.github.com",
				Host:        "api.github.com",
				Port:        443,
				Network:     "tcp",
				Mode:        "rule",
				MatchedRule: "final",
				Action:      "route",
				Outbound:    "HK-01",
				Chain:       []string{"proxy", "HK-01"},
				ResolvedIPs: []string{"140.82.121.6"},
				ElapsedMs:   15,
			},
			wantOut:   "HK-01",
			wantChain: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newTestHarness(t, subscription.NewFetcher(nil))
			h.handler.mu.Lock()
			h.handler.running = tc.running
			h.handler.routeMatch = tc.mockResp
			h.handler.routeMatchErr = tc.mockErr
			h.handler.mu.Unlock()

			got, err := h.svc.MatchRoute(context.Background(), tc.target, tc.port, tc.network)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("MatchRoute() err = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("MatchRoute() unexpected error: %v", err)
			}
			if got.Outbound != tc.wantOut || len(got.Chain) != tc.wantChain {
				t.Fatalf("MatchRoute() = %+v, want outbound=%q chainLen=%d", got, tc.wantOut, tc.wantChain)
			}
			if len(got.ResolvedIPs) != 1 || got.ResolvedIPs[0] != "140.82.121.6" {
				t.Fatalf("MatchRoute().ResolvedIPs = %#v", got.ResolvedIPs)
			}
		})
	}
}

func TestKiteServiceSubscriptionProxyModePersistence(t *testing.T) {
	t.Parallel()

	proxyHits := 0
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	t.Cleanup(proxySrv.Close)

	parsedProxy, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	port, err := strconv.Atoi(parsedProxy.Port())
	if err != nil {
		t.Fatalf("parse proxy port: %v", err)
	}

	h := newTestHarness(t, subscription.NewFetcher(nil))
	ctx := context.Background()

	st, err := h.store.State()
	if err != nil {
		t.Fatalf("store.State: %v", err)
	}
	st.MixedPort = port
	if err := h.store.SaveState(st); err != nil {
		t.Fatalf("store.SaveState: %v", err)
	}

	// AddSubscription(useProxy=true) 应经由 127.0.0.1:<MixedPort> 拉取并持久化 UseProxy=true。
	added, err := h.svc.AddSubscription(ctx, "ViaProxy", "http://example.invalid/sub.yaml", "clash", true, "")
	if err != nil {
		t.Fatalf("AddSubscription(useProxy=true) error = %v", err)
	}
	if !added.UseProxy {
		t.Fatalf("added.UseProxy = false, want true")
	}
	if proxyHits != 1 {
		t.Fatalf("proxyHits = %d, want 1", proxyHits)
	}

	// SetSubscriptionProxy 切换并持久化 UseProxy=false。
	toggled, err := h.svc.SetSubscriptionProxy(ctx, added.ID, false)
	if err != nil {
		t.Fatalf("SetSubscriptionProxy(false) error = %v", err)
	}
	if toggled.UseProxy {
		t.Fatalf("toggled.UseProxy = true, want false")
	}

	// RefreshSubscription(useProxy=true) 再次经代理拉取并重新持久化 UseProxy=true。
	refreshed, err := h.svc.RefreshSubscription(ctx, added.ID, true)
	if err != nil {
		t.Fatalf("RefreshSubscription(useProxy=true) error = %v", err)
	}
	if !refreshed.UseProxy {
		t.Fatalf("refreshed.UseProxy = false, want true")
	}
	if proxyHits != 2 {
		t.Fatalf("proxyHits = %d, want 2", proxyHits)
	}
}

func TestKiteServiceCheckUpdateAndOpenReleaseURL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("newer release available and picks highest semver", func(t *testing.T) {
		t.Parallel()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
			_, _ = w.Write([]byte(buildAtomFeedXML("https://github.com/rayz2099/kite", "v0.0.2-alpha.1", "v0.0.1")))
		}))
		t.Cleanup(apiSrv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		var openedURL string
		svc, err := NewKiteService(Config{
			IPCClient:    ipc.NewClient("/tmp/unused-kite-updater.sock"),
			Store:        store,
			Version:      "0.0.1",
			UpdateAPIURL: apiSrv.URL,
			OpenURLFn: func(_ context.Context, rawURL string) error {
				openedURL = rawURL
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}

		info, err := svc.CheckUpdate(ctx, false)
		if err != nil {
			t.Fatalf("CheckUpdate: %v", err)
		}
		if !info.HasUpdate || info.CurrentVersion != "0.0.1" || info.LatestVersion != "0.0.2-alpha.1" {
			t.Fatalf("unexpected UpdateInfo: %+v", info)
		}

		if err := svc.OpenReleaseURL(ctx, info.ReleaseURL); err != nil {
			t.Fatalf("OpenReleaseURL valid: %v", err)
		}
		if openedURL != info.ReleaseURL {
			t.Fatalf("openedURL = %q, want %q", openedURL, info.ReleaseURL)
		}

		if err := svc.OpenReleaseURL(ctx, "https://evil.example.com/kite"); !errors.Is(err, ErrInvalidReleaseURL) {
			t.Fatalf("OpenReleaseURL invalid err = %v, want %v", err, ErrInvalidReleaseURL)
		}
	})

	t.Run("empty atom feed returns HasUpdate=false cleanly", func(t *testing.T) {
		t.Parallel()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
			_, _ = w.Write([]byte(buildAtomFeedXML("https://github.com/rayz2099/kite")))
		}))
		t.Cleanup(apiSrv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		svc, err := NewKiteService(Config{
			IPCClient:    ipc.NewClient("/tmp/unused-kite-updater-draft.sock"),
			Store:        store,
			Version:      "0.0.2-alpha.1",
			UpdateAPIURL: apiSrv.URL,
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}

		info, err := svc.CheckUpdate(ctx, false)
		if err != nil {
			t.Fatalf("CheckUpdate(drafts only) unexpected error: %v", err)
		}
		if info.HasUpdate || info.ReleaseURL != githubReleasesPageURL {
			t.Fatalf("unexpected UpdateInfo on drafts only: %+v", info)
		}
	})

	t.Run("404 no release published yet returns HasUpdate=false cleanly", func(t *testing.T) {
		t.Parallel()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(apiSrv.Close)

		store, err := profile.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		svc, err := NewKiteService(Config{
			IPCClient:    ipc.NewClient("/tmp/unused-kite-updater-404.sock"),
			Store:        store,
			Version:      "0.0.2-alpha.1",
			UpdateAPIURL: apiSrv.URL,
		})
		if err != nil {
			t.Fatalf("NewKiteService: %v", err)
		}

		info, err := svc.CheckUpdate(ctx, false)
		if err != nil {
			t.Fatalf("CheckUpdate(404) unexpected error: %v", err)
		}
		if info.HasUpdate || info.ReleaseURL != githubReleasesPageURL {
			t.Fatalf("unexpected UpdateInfo on 404: %+v", info)
		}
	})
}

func TestIsNewerVersion(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		current string
		latest  string
		want    bool
	}{
		{name: "prerelease newer than previous patch", current: "0.0.1", latest: "0.0.2-alpha.1", want: true},
		{name: "stable newer than same prerelease", current: "0.0.2-alpha.1", latest: "0.0.2", want: true},
		{name: "prerelease not newer than same stable", current: "0.0.2", latest: "0.0.2-alpha.1", want: false},
		{name: "same prerelease not newer", current: "0.0.2-alpha.1", latest: "0.0.2-alpha.1", want: false},
		{name: "alpha.5 newer than alpha.3", current: "0.0.2-alpha.3", latest: "v0.0.2-alpha.5", want: true},
		{name: "alpha.2 newer than alpha.1", current: "0.0.2-alpha.1", latest: "0.0.2-alpha.2", want: true},
		{name: "alpha.10 newer than alpha.2 numeric", current: "0.0.2-alpha.2", latest: "0.0.2-alpha.10", want: true},
		{name: "beta.1 newer than alpha.9", current: "0.0.2-alpha.9", latest: "0.0.2-beta.1", want: true},
		{name: "alpha.1 not newer than alpha.2", current: "0.0.2-alpha.2", latest: "0.0.2-alpha.1", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isNewerVersion(tc.current, tc.latest); got != tc.want {
				t.Fatalf("isNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
			}
		})
	}
}

func TestTrayPolicyGroupInlineLatency(t *testing.T) {
	t.Parallel()

	ctrl := &TrayController{}
	item := ctrl.buildPolicyGroupItem(PolicyGroup{
		Tag:  "Proxy",
		Type: "selector",
		Now:  "HK-01",
		All:  []string{"HK-01", "JP-01"},
		Latencies: map[string]uint16{
			"HK-01": 42,
		},
	})

	if len(item.Submenu) != 2 {
		t.Fatalf("submenu len = %d, want 2", len(item.Submenu))
	}
	if !strings.Contains(item.Submenu[0].Label, "42 ms") || item.Submenu[0].Subtitle != "" {
		t.Fatalf("tested node menu item = {Label:%q Subtitle:%q}, want inline latency and empty subtitle",
			item.Submenu[0].Label, item.Submenu[0].Subtitle)
	}
	if item.Submenu[1].Label != "JP-01" || item.Submenu[1].Subtitle != "" {
		t.Fatalf("untested node menu item = {Label:%q Subtitle:%q}, want plain name and empty subtitle",
			item.Submenu[1].Label, item.Submenu[1].Subtitle)
	}
}
