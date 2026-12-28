package ipc_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/mitm"
)

type stubHandler struct {
	mu          sync.Mutex
	healthResp  ipc.HealthResponse
	healthErr   error
	statusResp  ipc.StatusResponse
	statusErr   error
	startErr    error
	stopErr     error
	reloadErr   error
	validateErr error
	modeErr     error
	policies    []ipc.PolicyGroup
	policiesErr error
	selectErr   error
	urlTestResp    ipc.URLTestResponse
	urlTestErr     error
	activityResp   ipc.ActivityResponse
	activityErr    error
	routeMatchResp ipc.RouteMatchResponse
	routeMatchErr  error
	mitmStatusResp ipc.MITMStatusResponse
	mitmCaptures   mitm.CaptureListResult
	mitmDetail     mitm.Entry
	mitmExport     []mitm.Entry
	mitmErr        error

	lastStart      ipc.StartRequest
	lastReload     ipc.StartRequest
	lastValidate   ipc.ValidateRequest
	lastMode       ipc.ModeRequest
	lastSelect     ipc.SelectRequest
	lastURLTest    ipc.URLTestRequest
	lastRouteMatch ipc.RouteMatchRequest
	lastMITMScope  mitm.Scope
	lastMITMToggle bool
	clearCalled    bool
	stopCalls      int
}

var _ ipc.Handler = (*stubHandler)(nil)

func (h *stubHandler) Health(_ context.Context) (ipc.HealthResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.healthResp, h.healthErr
}

func (h *stubHandler) Status(_ context.Context) (ipc.StatusResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusResp, h.statusErr
}

func (h *stubHandler) StartCore(_ context.Context, req ipc.StartRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastStart = req
	return h.startErr
}

func (h *stubHandler) StopCore(_ context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopCalls++
	return h.stopErr
}

func (h *stubHandler) ReloadCore(_ context.Context, req ipc.StartRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastReload = req
	return h.reloadErr
}

func (h *stubHandler) ValidateCore(_ context.Context, req ipc.ValidateRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastValidate = req
	return h.validateErr
}

func (h *stubHandler) SetMode(_ context.Context, req ipc.ModeRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastMode = req
	return h.modeErr
}

func (h *stubHandler) Policies(_ context.Context) ([]ipc.PolicyGroup, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.policies, h.policiesErr
}

func (h *stubHandler) SelectOutbound(_ context.Context, req ipc.SelectRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastSelect = req
	return h.selectErr
}

func (h *stubHandler) URLTest(_ context.Context, req ipc.URLTestRequest) (ipc.URLTestResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastURLTest = req
	return h.urlTestResp, h.urlTestErr
}

func (h *stubHandler) Activity(_ context.Context) (ipc.ActivityResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activityResp, h.activityErr
}

func (h *stubHandler) MatchRoute(_ context.Context, req ipc.RouteMatchRequest) (ipc.RouteMatchResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastRouteMatch = req
	return h.routeMatchResp, h.routeMatchErr
}

func (h *stubHandler) MITMStatus(_ context.Context) (ipc.MITMStatusResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmStatusResp, h.mitmErr
}

func (h *stubHandler) SetMITMEnabled(_ context.Context, req ipc.MITMToggleRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastMITMToggle = req.Enabled
	return h.mitmErr
}

func (h *stubHandler) SetMITMPaused(_ context.Context, req ipc.MITMToggleRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastMITMToggle = req.Enabled
	return h.mitmErr
}

func (h *stubHandler) AddMITMScope(_ context.Context, scope mitm.Scope) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastMITMScope = scope
	return h.mitmErr
}

func (h *stubHandler) RemoveMITMScope(_ context.Context, _ ipc.MITMRemoveScopeRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmErr
}

func (h *stubHandler) MITMCaptures(_ context.Context, _ mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmCaptures, h.mitmErr
}

func (h *stubHandler) ClearMITMCaptures(_ context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clearCalled = true
	return h.mitmErr
}

func (h *stubHandler) MITMCaptureDetail(_ context.Context, _ ipc.MITMCaptureDetailRequest) (mitm.Entry, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmDetail, h.mitmErr
}

func (h *stubHandler) MITMExportEntries(_ context.Context, _ mitm.CaptureFilter) ([]mitm.Entry, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmExport, h.mitmErr
}

func (h *stubHandler) UpsertMITMRewrite(_ context.Context, _ mitm.RewriteRule) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmErr
}

func (h *stubHandler) RemoveMITMRewrite(_ context.Context, _ ipc.MITMRemoveRewriteRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmErr
}

func (h *stubHandler) SyncMITMState(_ context.Context, _ ipc.MITMSyncStateRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mitmErr
}

func tempSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kite-ipc-*")
	if err != nil {
		t.Fatalf("create temp socket dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return filepath.Join(dir, "h.sock")
}

func startTestServer(t *testing.T, h ipc.Handler) (string, *ipc.Client, context.CancelFunc, <-chan error) {
	t.Helper()
	sock := tempSocketPath(t)
	ln, err := ipc.Listen(sock)
	if err != nil {
		t.Fatalf("listen test socket: %v", err)
	}

	srv := ipc.NewServer(sock, h, nil)
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.ServeListener(ctx, ln)
	}()

	client := ipc.NewClient(sock)
	t.Cleanup(func() {
		cancel()
		client.CloseIdleConnections()
		select {
		case serveErr := <-doneCh:
			if serveErr != nil {
				t.Errorf("server exit error: %v", serveErr)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("timed out waiting for server shutdown")
		}
	})

	return sock, client, cancel, doneCh
}

func TestClientServerRoundtrip(t *testing.T) {
	t.Parallel()

	startedAt := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	handler := &stubHandler{
		healthResp: ipc.HealthResponse{
			Version:  "0.1.0",
			PID:      4242,
			Elevated: true,
		},
		statusResp: ipc.StatusResponse{
			Running:       true,
			Mode:          "Rule",
			Modes:         []string{"Rule", "Global", "Direct"},
			TUNEnabled:    true,
			ActiveProfile: "prof-1",
			StartedAt:     startedAt,
		},
		policies: []ipc.PolicyGroup{
			{
				Tag:    "Proxy",
				Type:   "selector",
				Now:    "HK-01",
				All:    []string{"HK-01", "JP-01"},
				Delays: map[string]uint16{"HK-01": 42, "JP-01": 85},
			},
		},
		urlTestResp: ipc.URLTestResponse{
			Delays: map[string]uint16{"HK-01": 38, "JP-01": 79},
		},
	}

	_, client, _, _ := startTestServer(t, handler)

	t.Run("PingAndHealth", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		if err := client.Ping(ctx); err != nil {
			t.Fatalf("Ping() unexpected error: %v", err)
		}
		got, err := client.Health(ctx)
		if err != nil {
			t.Fatalf("Health() unexpected error: %v", err)
		}
		if got != handler.healthResp {
			t.Fatalf("Health() = %+v, want %+v", got, handler.healthResp)
		}
	})

	t.Run("Status", func(t *testing.T) {
		t.Parallel()
		got, err := client.Status(context.Background())
		if err != nil {
			t.Fatalf("Status() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(got, handler.statusResp) {
			t.Fatalf("Status() = %+v, want %+v", got, handler.statusResp)
		}
	})

	t.Run("StartReloadValidateStop", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfgBytes := []byte(`{"log":{"level":"info"}}`)

		startReq := ipc.StartRequest{ProfileID: "prof-1", ConfigJSON: cfgBytes}
		if err := client.StartCore(ctx, startReq); err != nil {
			t.Fatalf("StartCore() unexpected error: %v", err)
		}

		reloadReq := ipc.StartRequest{ProfileID: "prof-2", ConfigJSON: cfgBytes}
		if err := client.ReloadCore(ctx, reloadReq); err != nil {
			t.Fatalf("ReloadCore() unexpected error: %v", err)
		}

		valReq := ipc.ValidateRequest{ConfigJSON: cfgBytes}
		if err := client.ValidateCore(ctx, valReq); err != nil {
			t.Fatalf("ValidateCore() unexpected error: %v", err)
		}

		if err := client.StopCore(ctx); err != nil {
			t.Fatalf("StopCore() unexpected error: %v", err)
		}

		handler.mu.Lock()
		defer handler.mu.Unlock()
		if handler.lastStart.ProfileID != "prof-1" || !bytes.Equal(handler.lastStart.ConfigJSON, cfgBytes) {
			t.Fatalf("lastStart = %+v, want prof-1", handler.lastStart)
		}
		if handler.lastReload.ProfileID != "prof-2" {
			t.Fatalf("lastReload = %+v, want prof-2", handler.lastReload)
		}
		if !bytes.Equal(handler.lastValidate.ConfigJSON, cfgBytes) {
			t.Fatalf("lastValidate mismatch")
		}
		if handler.stopCalls != 1 {
			t.Fatalf("stopCalls = %d, want 1", handler.stopCalls)
		}
	})

	t.Run("ModePoliciesSelectAndURLTest", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		modeReq := ipc.ModeRequest{Mode: "Global"}
		if err := client.SetMode(ctx, modeReq); err != nil {
			t.Fatalf("SetMode() unexpected error: %v", err)
		}

		groups, err := client.Policies(ctx)
		if err != nil {
			t.Fatalf("Policies() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(groups, handler.policies) {
			t.Fatalf("Policies() = %+v, want %+v", groups, handler.policies)
		}

		selReq := ipc.SelectRequest{Group: "Proxy", Outbound: "JP-01"}
		if err := client.SelectOutbound(ctx, selReq); err != nil {
			t.Fatalf("SelectOutbound() unexpected error: %v", err)
		}

		testReq := ipc.URLTestRequest{Group: "Proxy", URL: "https://www.gstatic.com/generate_204"}
		testResp, err := client.URLTest(ctx, testReq)
		if err != nil {
			t.Fatalf("URLTest() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(testResp, handler.urlTestResp) {
			t.Fatalf("URLTest() = %+v, want %+v", testResp, handler.urlTestResp)
		}
	})
}

func TestServerErrorPropagation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		handlerErr error
		wantStatus int
	}{
		{
			name:       "InvalidRequest",
			handlerErr: ipc.ErrInvalidRequest,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "Unauthorized",
			handlerErr: ipc.ErrUnauthorized,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "NotRunning",
			handlerErr: ipc.ErrNotRunning,
			wantStatus: http.StatusConflict,
		},
		{
			name:       "Conflict",
			handlerErr: ipc.ErrConflict,
			wantStatus: http.StatusConflict,
		},
		{
			name:       "CustomAPIError",
			handlerErr: &ipc.APIError{StatusCode: http.StatusUnprocessableEntity, Message: "invalid config"},
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "InternalError",
			handlerErr: errors.New("boom"),
			wantStatus: http.StatusInternalServerError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := &stubHandler{modeErr: tc.handlerErr}
			_, client, _, _ := startTestServer(t, h)

			req := ipc.ModeRequest{Mode: "Rule"}
			err := client.SetMode(context.Background(), req)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}

			var apiErr *ipc.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *ipc.APIError, got %T: %v", err, err)
			}
			if apiErr.StatusCode != tc.wantStatus {
				t.Fatalf("StatusCode = %d, want %d (msg=%q)", apiErr.StatusCode, tc.wantStatus, apiErr.Message)
			}
		})
	}
}

func TestListenRemovesStaleSocketAndSetsPermissions(t *testing.T) {
	t.Parallel()

	t.Run("EmptyEndpointErrors", func(t *testing.T) {
		t.Parallel()
		if _, err := ipc.Listen(""); !errors.Is(err, ipc.ErrEmptyEndpoint) {
			t.Fatalf("Listen(\"\") = %v, want ErrEmptyEndpoint", err)
		}
		if _, err := ipc.DialContext(context.Background(), ""); !errors.Is(err, ipc.ErrEmptyEndpoint) {
			t.Fatalf("DialContext(\"\") = %v, want ErrEmptyEndpoint", err)
		}
	})

	t.Run("StaleFileCleanup", func(t *testing.T) {
		t.Parallel()
		sock := tempSocketPath(t)
		if err := os.WriteFile(sock, []byte("stale"), 0o600); err != nil {
			t.Fatalf("write stale file: %v", err)
		}

		ln, err := ipc.Listen(sock)
		if err != nil {
			t.Fatalf("Listen() over stale file failed: %v", err)
		}
		defer func() {
			_ = ln.Close()
		}()

		info, err := os.Stat(sock)
		if err != nil {
			t.Fatalf("stat socket: %v", err)
		}
		perm := info.Mode().Perm()
		if perm != 0o666 {
			t.Fatalf("socket perm = %#o, want 0o666", perm)
		}
	})
}

func TestServerGracefulShutdown(t *testing.T) {
	t.Parallel()

	sock := tempSocketPath(t)
	h := &stubHandler{healthResp: ipc.HealthResponse{Version: "test"}}
	srv := ipc.NewServer(sock, h, nil)

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(ctx)
	}()

	client := ipc.NewClient(sock)
	defer client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("server did not become reachable before deadline")
		}
		time.Sleep(15 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("Serve() returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Serve() did not exit cleanly after ctx cancel")
	}
}

func TestActivityRoundTrip(t *testing.T) {
	t.Parallel()

	sock := tempSocketPath(t)
	want := ipc.ActivityResponse{
		Running:           true,
		UploadRate:        1024,
		DownloadRate:      4096,
		TotalUpload:       10000,
		TotalDownload:     50000,
		DirectBytes:       12000,
		ProxyBytes:        48000,
		ActiveConnections: 1,
		Connections: []ipc.ConnectionSummary{
			{
				ID:       "conn-1",
				Host:     "github.com",
				Process:  "Safari",
				Rule:     "final",
				Outbound: "HK-01",
				Chain:    []string{"HK-01", "Proxy"},
				Network:  "tcp",
				Upload:   1000,
				Download: 4000,
				Start:    "2026-12-04T12:00:00Z",
			},
		},
		RecentConnections: []ipc.ConnectionSummary{
			{
				ID:       "conn-closed-1",
				Host:     "example.com",
				Process:  "curl",
				Rule:     "final",
				Outbound: "direct",
				Chain:    []string{"direct"},
				Network:  "tcp",
				Upload:   100,
				Download: 200,
				Start:    "2026-12-04T11:59:00Z",
			},
		},
		ByClient: []ipc.TrafficBucket{{Name: "Safari", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
		ByDomain: []ipc.TrafficBucket{{Name: "github.com", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
		ByPolicy: []ipc.TrafficBucket{{Name: "HK-01", Upload: 1000, Download: 4000, Total: 5000, Connections: 1}},
	}
	h := &stubHandler{activityResp: want}
	srv := ipc.NewServer(sock, h, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx)
	}()

	client := ipc.NewClient(sock)
	defer client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not become reachable")
		}
		time.Sleep(15 * time.Millisecond)
	}

	got, err := client.Activity(context.Background())
	if err != nil {
		t.Fatalf("Activity() failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Activity() = %#v, want %#v", got, want)
	}
}

func TestRouteMatchRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		req        ipc.RouteMatchRequest
		resp       ipc.RouteMatchResponse
		handlerErr error
		wantStatus int
	}{
		{
			name: "matched domain route",
			req:  ipc.RouteMatchRequest{Target: "https://api.github.com", Port: 443, Network: "tcp"},
			resp: ipc.RouteMatchResponse{
				Target:      "https://api.github.com",
				Host:        "api.github.com",
				Port:        443,
				Network:     "tcp",
				Mode:        "rule",
				MatchedRule: "domain_suffix=github.com => route(proxy)",
				Action:      "route",
				Outbound:    "HK-01",
				Chain:       []string{"proxy", "HK-01"},
				ResolvedIPs: []string{"140.82.121.6"},
				ElapsedMs:   12,
			},
		},
		{
			name:       "invalid request error",
			req:        ipc.RouteMatchRequest{Target: ""},
			handlerErr: ipc.ErrInvalidRequest,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "core not running conflict",
			req:        ipc.RouteMatchRequest{Target: "example.com"},
			handlerErr: ipc.ErrNotRunning,
			wantStatus: http.StatusConflict,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sock := tempSocketPath(t)
			h := &stubHandler{
				routeMatchResp: tc.resp,
				routeMatchErr:  tc.handlerErr,
			}
			srv := ipc.NewServer(sock, h, nil)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				_ = srv.Serve(ctx)
			}()

			client := ipc.NewClient(sock)
			defer client.CloseIdleConnections()

			deadline := time.Now().Add(2 * time.Second)
			for {
				if err := client.Ping(context.Background()); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("server did not become reachable")
				}
				time.Sleep(15 * time.Millisecond)
			}

			got, err := client.MatchRoute(context.Background(), tc.req)
			if tc.wantStatus != 0 {
				var apiErr *ipc.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.wantStatus {
					t.Fatalf("MatchRoute() err = %v, want status %d", err, tc.wantStatus)
				}
				return
			}
			if err != nil {
				t.Fatalf("MatchRoute() unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.resp) {
				t.Fatalf("MatchRoute() = %#v, want %#v", got, tc.resp)
			}
			if !reflect.DeepEqual(h.lastRouteMatch, tc.req) {
				t.Fatalf("handler received req = %#v, want %#v", h.lastRouteMatch, tc.req)
			}
		})
	}
}

func TestClientServerMITMRoundtrip(t *testing.T) {
	t.Parallel()

	handler := &stubHandler{
		mitmStatusResp: ipc.MITMStatusResponse{
			Enabled:      true,
			Paused:       false,
			Scopes:       []mitm.Scope{{ID: "s1", Domain: []string{"api.example.com"}}},
			CaptureCount: 1,
		},
		mitmCaptures: mitm.CaptureListResult{
			Total: 1,
			Items: []mitm.EntrySummary{{ID: "cap-1", Host: "api.example.com", Method: "GET", Path: "/v1", Status: 200}},
		},
		mitmDetail: mitm.Entry{ID: "cap-1", Host: "api.example.com", Method: "GET", Path: "/v1", Status: 200, Complete: true},
		mitmExport: []mitm.Entry{{ID: "cap-1", Host: "api.example.com"}},
	}

	_, client, _, _ := startTestServer(t, handler)
	ctx := context.Background()

	st, err := client.MITMStatus(ctx)
	if err != nil || !reflect.DeepEqual(st, handler.mitmStatusResp) {
		t.Fatalf("MITMStatus() = (%+v, %v), want %+v", st, err, handler.mitmStatusResp)
	}
	if err := client.SetMITMEnabled(ctx, ipc.MITMToggleRequest{Enabled: true}); err != nil {
		t.Fatalf("SetMITMEnabled() error = %v", err)
	}
	if err := client.SetMITMPaused(ctx, ipc.MITMToggleRequest{Enabled: true}); err != nil {
		t.Fatalf("SetMITMPaused() error = %v", err)
	}
	scope := mitm.Scope{ID: "s2", ClientIP: []string{"192.168.1.50"}}
	if err := client.AddMITMScope(ctx, scope); err != nil {
		t.Fatalf("AddMITMScope() error = %v", err)
	}
	if !reflect.DeepEqual(handler.lastMITMScope, scope) {
		t.Fatalf("lastMITMScope = %+v, want %+v", handler.lastMITMScope, scope)
	}
	if err := client.RemoveMITMScope(ctx, ipc.MITMRemoveScopeRequest{ID: "s2"}); err != nil {
		t.Fatalf("RemoveMITMScope() error = %v", err)
	}
	caps, err := client.MITMCaptures(ctx, mitm.CaptureFilter{Domain: "example.com"})
	if err != nil || len(caps.Items) != 1 || caps.Items[0].ID != "cap-1" {
		t.Fatalf("MITMCaptures() = (%+v, %v)", caps, err)
	}
	detail, err := client.MITMCaptureDetail(ctx, ipc.MITMCaptureDetailRequest{ID: "cap-1"})
	if err != nil || detail.ID != "cap-1" {
		t.Fatalf("MITMCaptureDetail() = (%+v, %v)", detail, err)
	}
	exported, err := client.MITMExportEntries(ctx, mitm.CaptureFilter{})
	if err != nil || len(exported) != 1 {
		t.Fatalf("MITMExportEntries() = (%+v, %v)", exported, err)
	}
	if err := client.ClearMITMCaptures(ctx); err != nil {
		t.Fatalf("ClearMITMCaptures() error = %v", err)
	}
	if err := client.UpsertMITMRewrite(ctx, mitm.RewriteRule{ID: "rw1", Type: "mock", URLRegex: "https://a.example/", MockBody: "ok"}); err != nil {
		t.Fatalf("UpsertMITMRewrite() error = %v", err)
	}
	if err := client.RemoveMITMRewrite(ctx, ipc.MITMRemoveRewriteRequest{ID: "rw1"}); err != nil {
		t.Fatalf("RemoveMITMRewrite() error = %v", err)
	}
}
