package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

const sampleClashYAML = `
proxies:
  - name: "HK-01"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "JP-01"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: secret
`

const sampleClashYAMLUpdated = `
proxies:
  - name: "HK-01"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "JP-01"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "SG-01"
    type: ss
    server: 198.51.100.12
    port: 8388
    cipher: aes-128-gcm
    password: secret
`

type fakeHelperHandler struct {
	mu            sync.Mutex
	version       string
	running       bool
	mode          string
	setModeErr    error
	tunEnabled    bool
	activeProfile string
	lastConfig    []byte
	startCalls    int
	reloadCalls   int
	validateCalls int
	validateErr   error
	groups        []ipc.PolicyGroup
	delays        map[string]uint16
	activity      ipc.ActivityResponse
	routeMatch    ipc.RouteMatchResponse
	routeMatchErr error
	mitmEnabled   bool
	mitmPaused    bool
	mitmScopes    []mitm.Scope
	mitmEntries   []mitm.Entry
	mitmToggleErr error
}

func newFakeHelperHandler() *fakeHelperHandler {
	return &fakeHelperHandler{
		mode: "rule",
		groups: []ipc.PolicyGroup{
			{
				Tag:  "proxy",
				Type: "selector",
				Now:  "HK-01",
				All:  []string{"HK-01", "JP-01"},
				Delays: map[string]uint16{
					"HK-01": 35,
					"JP-01": 62,
				},
			},
		},
		delays: map[string]uint16{
			"HK-01": 28,
			"JP-01": 54,
		},
	}
}

func (f *fakeHelperHandler) Health(_ context.Context) (ipc.HealthResponse, error) {
	f.mu.Lock()
	ver := f.version
	f.mu.Unlock()
	if ver == "" {
		ver = "test"
	}
	return ipc.HealthResponse{Version: ver, PID: 1234, Elevated: true}, nil
}

func (f *fakeHelperHandler) Status(_ context.Context) (ipc.StatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return ipc.StatusResponse{
		Running:       f.running,
		Mode:          f.mode,
		Modes:         []string{"rule", "global", "direct"},
		TUNEnabled:    f.tunEnabled,
		ActiveProfile: f.activeProfile,
	}, nil
}

func (f *fakeHelperHandler) StartCore(_ context.Context, req ipc.StartRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running {
		return ipc.ErrConflict
	}
	f.running = true
	f.activeProfile = req.ProfileID
	f.lastConfig = append([]byte(nil), req.ConfigJSON...)
	f.tunEnabled = configHasTUN(req.ConfigJSON)
	f.startCalls++
	return nil
}

func (f *fakeHelperHandler) StopCore(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return ipc.ErrNotRunning
	}
	f.running = false
	return nil
}

func (f *fakeHelperHandler) ReloadCore(_ context.Context, req ipc.StartRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	f.activeProfile = req.ProfileID
	f.lastConfig = append([]byte(nil), req.ConfigJSON...)
	f.tunEnabled = configHasTUN(req.ConfigJSON)
	f.reloadCalls++
	return nil
}

func (f *fakeHelperHandler) ValidateCore(_ context.Context, req ipc.ValidateRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validateCalls++
	if f.validateErr != nil {
		return f.validateErr
	}
	if !json.Valid(req.ConfigJSON) {
		return ipc.ErrInvalidRequest
	}
	return nil
}

func (f *fakeHelperHandler) SetMode(_ context.Context, req ipc.ModeRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setModeErr != nil {
		return f.setModeErr
	}
	if !f.running {
		return ipc.ErrNotRunning
	}
	f.mode = req.Mode
	return nil
}

func (f *fakeHelperHandler) Policies(_ context.Context) ([]ipc.PolicyGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return nil, ipc.ErrNotRunning
	}
	out := make([]ipc.PolicyGroup, len(f.groups))
	copy(out, f.groups)
	return out, nil
}

func (f *fakeHelperHandler) SelectOutbound(_ context.Context, req ipc.SelectRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return ipc.ErrNotRunning
	}
	for i := range f.groups {
		if f.groups[i].Tag == req.Group {
			f.groups[i].Now = req.Outbound
			return nil
		}
	}
	return ipc.ErrInvalidRequest
}

func (f *fakeHelperHandler) URLTest(_ context.Context, req ipc.URLTestRequest) (ipc.URLTestResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return ipc.URLTestResponse{}, ipc.ErrNotRunning
	}
	if req.Outbound != "" {
		delay, ok := f.delays[req.Outbound]
		if !ok {
			return ipc.URLTestResponse{}, ipc.ErrInvalidRequest
		}
		return ipc.URLTestResponse{Delays: map[string]uint16{req.Outbound: delay}}, nil
	}
	copied := make(map[string]uint16, len(f.delays))
	for k, v := range f.delays {
		copied[k] = v
	}
	return ipc.URLTestResponse{Delays: copied}, nil
}

func (f *fakeHelperHandler) Activity(_ context.Context) (ipc.ActivityResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return ipc.ActivityResponse{Running: false}, nil
	}
	resp := f.activity
	resp.Running = true
	return resp, nil
}

func (f *fakeHelperHandler) MatchRoute(_ context.Context, req ipc.RouteMatchRequest) (ipc.RouteMatchResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.routeMatchErr != nil {
		return ipc.RouteMatchResponse{}, f.routeMatchErr
	}
	if !f.running {
		return ipc.RouteMatchResponse{}, ipc.ErrNotRunning
	}
	resp := f.routeMatch
	if resp.Target == "" {
		resp.Target = req.Target
	}
	if resp.Port == 0 {
		resp.Port = req.Port
	}
	if resp.Network == "" {
		resp.Network = req.Network
	}
	return resp, nil
}

func (f *fakeHelperHandler) MITMStatus(_ context.Context) (ipc.MITMStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return ipc.MITMStatusResponse{
		Enabled:      f.mitmEnabled,
		Paused:       f.mitmPaused,
		Scopes:       append([]mitm.Scope(nil), f.mitmScopes...),
		CaptureCount: len(f.mitmEntries),
	}, nil
}

func (f *fakeHelperHandler) SetMITMEnabled(_ context.Context, req ipc.MITMToggleRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mitmToggleErr != nil {
		return f.mitmToggleErr
	}
	f.mitmEnabled = req.Enabled
	return nil
}

func (f *fakeHelperHandler) SetMITMPaused(_ context.Context, req ipc.MITMToggleRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mitmPaused = req.Enabled
	return nil
}

func (f *fakeHelperHandler) AddMITMScope(_ context.Context, scope mitm.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.mitmScopes {
		if s.ID == scope.ID {
			return fmt.Errorf("%w: duplicate scope %s", ipc.ErrConflict, scope.ID)
		}
	}
	f.mitmScopes = append(f.mitmScopes, scope)
	return nil
}

func (f *fakeHelperHandler) RemoveMITMScope(_ context.Context, req ipc.MITMRemoveScopeRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, s := range f.mitmScopes {
		if s.ID == req.ID {
			f.mitmScopes = append(f.mitmScopes[:i], f.mitmScopes[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: scope %s", ipc.ErrNotFound, req.ID)
}

func (f *fakeHelperHandler) MITMCaptures(_ context.Context, _ mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]mitm.EntrySummary, 0, len(f.mitmEntries))
	for _, e := range f.mitmEntries {
		items = append(items, mitm.EntrySummary{
			ID:               e.ID,
			Complete:         e.Complete,
			Timestamp:        e.Timestamp,
			DurationMs:       e.DurationMs,
			Scheme:           e.Scheme,
			Host:             e.Host,
			Method:           e.Method,
			Path:             e.Path,
			Status:           e.Status,
			ClientIP:         e.ClientIP,
			ProcessName:      e.ProcessName,
			RequestBodySize:  e.RequestBodySize,
			ResponseBodySize: e.ResponseBodySize,
		})
	}
	return mitm.CaptureListResult{
		Total:  len(items),
		Paused: f.mitmPaused,
		Items:  items,
	}, nil
}

func (f *fakeHelperHandler) ClearMITMCaptures(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mitmEntries = nil
	return nil
}

func (f *fakeHelperHandler) MITMCaptureDetail(_ context.Context, req ipc.MITMCaptureDetailRequest) (mitm.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.mitmEntries {
		if e.ID == req.ID {
			return e, nil
		}
	}
	return mitm.Entry{}, fmt.Errorf("%w: capture %s", ipc.ErrNotFound, req.ID)
}

func (f *fakeHelperHandler) MITMExportEntries(_ context.Context, _ mitm.CaptureFilter) ([]mitm.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mitm.Entry(nil), f.mitmEntries...), nil
}

func (f *fakeHelperHandler) UpsertMITMRewrite(_ context.Context, _ mitm.RewriteRule) error {
	return nil
}

func (f *fakeHelperHandler) RemoveMITMRewrite(_ context.Context, _ ipc.MITMRemoveRewriteRequest) error {
	return nil
}

func (f *fakeHelperHandler) SyncMITMState(_ context.Context, _ ipc.MITMSyncStateRequest) error {
	return nil
}

func configHasTUN(raw []byte) bool {
	var doc struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	for _, in := range doc.Inbounds {
		if in["type"] == "tun" || in["tag"] == "tun-in" {
			return true
		}
	}
	return false
}

type fakeDesktopRuntime struct {
	mu             sync.Mutex
	openAtLogin    bool
	setLoginCalls  int
	setLoginErr    error
	themes         []string
	openedLogDirs  []string
	openLogDirErr  error
	pickedFilePath string
	pickFileErr    error
	pickFileCalls  int
	saveFilePath   string
	saveFileErr    error
	saveFileCalls  int
	lastSaveTitle  string
	lastSaveName   string
	quitCalls      int
}

func (f *fakeDesktopRuntime) OpenAtLogin() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.openAtLogin
}

func (f *fakeDesktopRuntime) SetOpenAtLogin(open bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setLoginCalls++
	if f.setLoginErr != nil {
		return f.setLoginErr
	}
	f.openAtLogin = open
	return nil
}

func (f *fakeDesktopRuntime) SetThemeSource(theme string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.themes = append(f.themes, theme)
}

func (f *fakeDesktopRuntime) OpenDir(_ context.Context, dir string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openLogDirErr != nil {
		return f.openLogDirErr
	}
	f.openedLogDirs = append(f.openedLogDirs, dir)
	return nil
}

func (f *fakeDesktopRuntime) PickSubscriptionFile(_ context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pickFileCalls++
	if f.pickFileErr != nil {
		return "", f.pickFileErr
	}
	return f.pickedFilePath, nil
}

func (f *fakeDesktopRuntime) SaveFile(_ context.Context, title, defaultName, _ string, _ []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saveFileCalls++
	f.lastSaveTitle = title
	f.lastSaveName = defaultName
	if f.saveFileErr != nil {
		return "", f.saveFileErr
	}
	return f.saveFilePath, nil
}

func (f *fakeDesktopRuntime) Quit() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quitCalls++
}

type testHarness struct {
	svc           *KiteService
	handler       *fakeHelperHandler
	store         *profile.Store
	desktop       *fakeDesktopRuntime
	stateCalls    *atomic.Int32
	uninstallCnt  *atomic.Int32
	guiLogPath    string
	helperLogPath string
	logDir        string
	appliedLevel  *atomic.Value
}

func newTestHarness(t *testing.T, fetcher *subscription.Fetcher) *testHarness {
	t.Helper()

	tmpDir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "kite-test-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(sockDir)
	})
	sockPath := filepath.Join(sockDir, "h.sock")
	storeDir := filepath.Join(tmpDir, "store")

	store, err := profile.NewStore(storeDir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	handler := newFakeHelperHandler()
	srv := ipc.NewServer(sockPath, handler, nil)

	ln, err := ipc.Listen(sockPath)
	if err != nil {
		t.Fatalf("listen ipc: %v", err)
	}

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.ServeListener(srvCtx, ln)
	}()

	client := ipc.NewClient(sockPath)
	t.Cleanup(func() {
		client.CloseIdleConnections()
		cancelSrv()
		select {
		case <-srvDone:
		case <-time.After(3 * time.Second):
			t.Errorf("ipc server did not shut down in time")
		}
	})

	logDir := filepath.Join(tmpDir, "logs")
	guiLogPath := filepath.Join(logDir, "kite.log")
	helperLogPath := filepath.Join(logDir, "kite-helper.log")
	desktop := &fakeDesktopRuntime{}
	stateCalls := &atomic.Int32{}
	uninstallCnt := &atomic.Int32{}
	appliedLevel := &atomic.Value{}
	cfg := Config{
		IPCClient:     client,
		Store:         store,
		Fetcher:       fetcher,
		Platform:      "darwin",
		Version:       DefaultVersion,
		LogDir:        logDir,
		GUILogPath:    guiLogPath,
		HelperLogPath: helperLogPath,
		Desktop:       desktop,
		SystemProxy:   systemProxyControllerFunc(func(context.Context, bool, string, int) error { return nil }),
		SetLogLevel: func(level string) error {
			appliedLevel.Store(level)
			return nil
		},
		UninstallFn: func(_ context.Context) error {
			uninstallCnt.Add(1)
			return nil
		},
		IsInstalled:   func() bool { return true },
		OnStateChange: func() { stateCalls.Add(1) },
	}
	svc, err := NewKiteService(cfg)
	if err != nil {
		t.Fatalf("new kite service: %v", err)
	}

	return &testHarness{
		svc:           svc,
		handler:       handler,
		store:         store,
		desktop:       desktop,
		stateCalls:    stateCalls,
		uninstallCnt:  uninstallCnt,
		guiLogPath:    guiLogPath,
		helperLogPath: helperLogPath,
		logDir:        logDir,
		appliedLevel:  appliedLevel,
	}
}

func TestKiteServiceEndToEndLifecycle(t *testing.T) {
	t.Parallel()

	var payload atomic.Value
	payload.Store(sampleClashYAML)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload.Load().(string)))
	}))
	t.Cleanup(subSrv.Close)

	fetcher := subscription.NewFetcher(subSrv.Client())
	h := newTestHarness(t, fetcher)
	ctx := context.Background()

	// 1. AddSubscription fetches, parses, synthesizes and saves Draft without starting Core.
	added, err := h.svc.AddSubscription(ctx, "Primary", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if !added.HasDraft || added.Applied {
		t.Fatalf("expected HasDraft=true Applied=false, got %+v", added)
	}
	if added.NodeCount != 2 {
		t.Fatalf("expected NodeCount=2, got %d", added.NodeCount)
	}

	// 2. ApplySubscription validates via Helper, applies Draft, and starts Core.
	status, err := h.svc.ApplySubscription(ctx, added.ID)
	if err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}
	if !status.Running || status.ActiveProfileID != added.ID || status.ActiveProfileName != "Primary" {
		t.Fatalf("unexpected status after apply: %+v", status)
	}
	if h.handler.validateCalls != 1 || h.handler.startCalls != 1 {
		t.Fatalf("expected 1 validate & 1 start call, got validate=%d start=%d", h.handler.validateCalls, h.handler.startCalls)
	}

	// 3. RefreshSubscription updates Draft WITHOUT interrupting running Core.
	payload.Store(sampleClashYAMLUpdated)
	refreshed, err := h.svc.RefreshSubscription(ctx, added.ID, false)
	if err != nil {
		t.Fatalf("RefreshSubscription: %v", err)
	}
	if refreshed.NodeCount != 3 || !refreshed.HasDraft {
		t.Fatalf("unexpected refreshed item: %+v", refreshed)
	}
	if h.handler.reloadCalls != 0 {
		t.Fatalf("refresh must not reload running core, got reloadCalls=%d", h.handler.reloadCalls)
	}

	// 4. SetTUNEnabled re-synthesizes active profile with TUN enabled, validates, persists, and reloads Core.
	tunStatus, err := h.svc.SetTUNEnabled(ctx, true)
	if err != nil {
		t.Fatalf("SetTUNEnabled(true): %v", err)
	}
	if !tunStatus.Running || !tunStatus.TUNEnabled {
		t.Fatalf("expected Running=true TUNEnabled=true, got %+v", tunStatus)
	}
	if h.handler.reloadCalls != 1 {
		t.Fatalf("expected reloadCalls=1 after TUN toggle, got %d", h.handler.reloadCalls)
	}

	// 5. SetMode updates persisted state and syncs to running Core.
	modeStatus, err := h.svc.SetMode(ctx, "global")
	if err != nil {
		t.Fatalf("SetMode(global): %v", err)
	}
	if modeStatus.Mode != "global" {
		t.Fatalf("expected mode=global, got %q", modeStatus.Mode)
	}

	// 6. PolicyGroups, SelectOutbound, URLTestGroup, URLTestOutbound.
	groups, err := h.svc.PolicyGroups(ctx)
	if err != nil {
		t.Fatalf("PolicyGroups: %v", err)
	}
	if len(groups) != 1 || groups[0].Now != "HK-01" {
		t.Fatalf("unexpected policy groups: %+v", groups)
	}

	if err := h.svc.SelectOutbound(ctx, "proxy", "JP-01"); err != nil {
		t.Fatalf("SelectOutbound: %v", err)
	}
	groups, err = h.svc.PolicyGroups(ctx)
	if err != nil {
		t.Fatalf("PolicyGroups after select: %v", err)
	}
	if groups[0].Now != "JP-01" {
		t.Fatalf("expected Now=JP-01, got %q", groups[0].Now)
	}

	groupDelays, err := h.svc.URLTestGroup(ctx, "proxy")
	if err != nil {
		t.Fatalf("URLTestGroup: %v", err)
	}
	if groupDelays["HK-01"] != 28 || groupDelays["JP-01"] != 54 {
		t.Fatalf("unexpected group delays: %+v", groupDelays)
	}

	hkDelay, err := h.svc.URLTestOutbound(ctx, "HK-01")
	if err != nil {
		t.Fatalf("URLTestOutbound: %v", err)
	}
	if hkDelay != 28 {
		t.Fatalf("expected HK-01 delay=28, got %d", hkDelay)
	}

	// 7. StopCore & DeleteSubscription.
	stopped, err := h.svc.StopCore(ctx)
	if err != nil {
		t.Fatalf("StopCore: %v", err)
	}
	if stopped.Running {
		t.Fatalf("expected Running=false after StopCore")
	}

	if err := h.svc.DeleteSubscription(ctx, added.ID); err != nil {
		t.Fatalf("DeleteSubscription: %v", err)
	}
	subs, err := h.svc.ListSubscriptions(ctx)
	if err != nil {
		t.Fatalf("ListSubscriptions: %v", err)
	}
	if len(subs) != 0 {
		t.Fatalf("expected 0 subscriptions after delete, got %d", len(subs))
	}
	if h.stateCalls.Load() == 0 {
		t.Fatalf("expected OnStateChange callback to be invoked")
	}
}

func TestKiteServiceSetModeValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mode    string
		want    string
		wantErr error
	}{
		{name: "rule lowercase", mode: "rule", want: "rule"},
		{name: "global mixed case", mode: "Global", want: "global"},
		{name: "direct uppercase", mode: "DIRECT", want: "direct"},
		{name: "empty mode rejected", mode: "", wantErr: ErrInvalidMode},
		{name: "unknown mode rejected", mode: "script", wantErr: ErrInvalidMode},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newTestHarness(t, nil)
			st, err := h.svc.SetMode(context.Background(), tc.mode)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SetMode(%q) err=%v, want %v", tc.mode, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SetMode(%q) unexpected err: %v", tc.mode, err)
			}
			if st.Mode != tc.want {
				t.Fatalf("SetMode(%q) mode=%q, want %q", tc.mode, st.Mode, tc.want)
			}
		})
	}
}

func TestKiteServiceSetModeHelperFailurePreservesState(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t, nil)
	ctx := context.Background()

	// 先将持久化模式设为 global，再模拟运行中的 Helper 拒绝切换回 rule。
	if _, err := h.svc.SetMode(ctx, "global"); err != nil {
		t.Fatalf("initial SetMode(global): %v", err)
	}
	h.handler.mu.Lock()
	h.handler.running = true
	h.handler.mode = "global"
	h.handler.setModeErr = ipc.ErrInvalidRequest
	h.handler.mu.Unlock()

	if _, err := h.svc.SetMode(ctx, "rule"); err == nil {
		t.Fatal("expected SetMode(rule) error when helper rejects mode")
	}

	st, err := h.svc.store.State()
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if st.Mode != "global" {
		t.Fatalf("persisted state.Mode = %q, want %q after helper rejection", st.Mode, "global")
	}
}

func TestKiteServiceInstallHelper(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "kite-helper")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake helper: %v", err)
	}

	store, err := profile.NewStore(filepath.Join(tmpDir, "store"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	client := ipc.NewClient(filepath.Join(tmpDir, "unused.sock"))
	t.Cleanup(client.CloseIdleConnections)

	var installedPath string
	svc, err := NewKiteService(Config{
		IPCClient:    client,
		Store:        store,
		HelperBinary: fakeBin,
		InstallFn: func(_ context.Context, binaryPath string) error {
			installedPath = binaryPath
			return nil
		},
		IsInstalled: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("NewKiteService: %v", err)
	}

	if err := svc.InstallHelper(context.Background()); err != nil {
		t.Fatalf("InstallHelper: %v", err)
	}
	if installedPath != fakeBin {
		t.Fatalf("InstallFn got %q, want %q", installedPath, fakeBin)
	}
}

func TestLocateHelperBinary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		goos    string
		setup   func(t *testing.T, root string) (execPath, wantPath string)
		wantErr error
	}{
		{
			name: "DarwinAppBundleResources",
			goos: "darwin",
			setup: func(t *testing.T, root string) (string, string) {
				t.Helper()
				macosDir := filepath.Join(root, "Kite Dev.app", "Contents", "MacOS")
				resDir := filepath.Join(root, "Kite Dev.app", "Contents", "Resources")
				if err := os.MkdirAll(macosDir, 0o755); err != nil {
					t.Fatalf("mkdir macos: %v", err)
				}
				if err := os.MkdirAll(resDir, 0o755); err != nil {
					t.Fatalf("mkdir resources: %v", err)
				}
				execPath := filepath.Join(macosDir, "Kite Dev")
				helperPath := filepath.Join(resDir, "kite-helper")
				if err := os.WriteFile(helperPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatalf("write helper: %v", err)
				}
				return execPath, helperPath
			},
		},
		{
			name: "DarwinFlatSibling",
			goos: "darwin",
			setup: func(t *testing.T, root string) (string, string) {
				t.Helper()
				execPath := filepath.Join(root, "kite")
				helperPath := filepath.Join(root, "kite-helper")
				if err := os.WriteFile(helperPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatalf("write helper: %v", err)
				}
				return execPath, helperPath
			},
		},
		{
			name: "WindowsSiblingExe",
			goos: "windows",
			setup: func(t *testing.T, root string) (string, string) {
				t.Helper()
				execPath := filepath.Join(root, "kite.exe")
				helperPath := filepath.Join(root, "kite-helper.exe")
				if err := os.WriteFile(helperPath, []byte("MZ"), 0o755); err != nil {
					t.Fatalf("write helper exe: %v", err)
				}
				return execPath, helperPath
			},
		},
		{
			name: "LinuxSibling",
			goos: "linux",
			setup: func(t *testing.T, root string) (string, string) {
				t.Helper()
				execPath := filepath.Join(root, "kite-dev")
				helperPath := filepath.Join(root, "kite-helper")
				if err := os.WriteFile(helperPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatalf("write linux helper: %v", err)
				}
				return execPath, helperPath
			},
		},
		{
			name: "MissingReturnsNotFound",
			goos: "darwin",
			setup: func(t *testing.T, root string) (string, string) {
				t.Helper()
				macosDir := filepath.Join(root, "Kite Dev.app", "Contents", "MacOS")
				if err := os.MkdirAll(macosDir, 0o755); err != nil {
					t.Fatalf("mkdir macos: %v", err)
				}
				return filepath.Join(macosDir, "Kite Dev"), ""
			},
			wantErr: ErrHelperBinaryNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			execPath, wantPath := tc.setup(t, t.TempDir())
			got, err := locateHelperBinary(execPath, tc.goos)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("locateHelperBinary() err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("locateHelperBinary() unexpected error: %v", err)
			}
			if got != wantPath {
				t.Fatalf("locateHelperBinary()=%q, want %q", got, wantPath)
			}
		})
	}
}

func TestKiteServiceTUNToggleLossless(t *testing.T) {
	t.Parallel()

	const nativeSingBoxJSON = `{
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088},
    {"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"], "route_address": ["0.0.0.0/1", "128.0.0.0/1"]}
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct-out"}
  ],
  "route": {
    "rules": [
      {"inbound": "tun-in", "action": "sniff"},
      {"inbound": ["tun-in"], "protocol": "dns", "action": "hijack-dns"},
      {"clash_mode": "direct", "outbound": "direct-out"}
    ],
    "final": "direct-out"
  }
}`

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(nativeSingBoxJSON))
	}))
	t.Cleanup(subSrv.Close)

	fetcher := subscription.NewFetcher(subSrv.Client())
	h := newTestHarness(t, fetcher)
	ctx := context.Background()

	// 先将 TUN 置为开启，模拟原生 TUN 订阅的常规使用路径。
	if _, err := h.svc.SetTUNEnabled(ctx, true); err != nil {
		t.Fatalf("initial SetTUNEnabled(true): %v", err)
	}

	added, err := h.svc.AddSubscription(ctx, "NativeTUN", subSrv.URL, "sing-box", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, added.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}

	assertHasCustomTUN := func(label string, raw []byte) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: unmarshal config: %v", label, err)
		}
		inbounds, _ := doc["inbounds"].([]any)
		foundCustomTUN := false
		for _, item := range inbounds {
			obj, _ := item.(map[string]any)
			if obj["tag"] == "tun-in" {
				routeAddrs, _ := obj["route_address"].([]any)
				if len(routeAddrs) == 2 {
					foundCustomTUN = true
				}
			}
		}
		if !foundCustomTUN {
			t.Fatalf("%s: expected original tun-in with route_address intact, got %s", label, string(raw))
		}

		route, _ := doc["route"].(map[string]any)
		rules, _ := route["rules"].([]any)
		if len(rules) != 3 {
			t.Fatalf("%s: expected all 3 route rules preserved, got %d", label, len(rules))
		}
	}

	// 1. TUN = true: Helper 收到原始 tun-in 与全部 3 条路由规则。
	h.handler.mu.Lock()
	cfgOn1 := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	assertHasCustomTUN("initial TUN=true", cfgOn1)

	// 2. TUN = false: Helper 收到剥离 tun-in 与对应 2 条规则后的配置，但磁盘 Applied 保持原样。
	stOff, err := h.svc.SetTUNEnabled(ctx, false)
	if err != nil {
		t.Fatalf("SetTUNEnabled(false): %v", err)
	}
	if stOff.TUNEnabled {
		t.Fatalf("expected TUNEnabled=false, got true")
	}

	h.handler.mu.Lock()
	cfgOff := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	if configHasTUN(cfgOff) {
		t.Fatalf("expected Helper config to strip tun-in when TUN=false")
	}
	var offDoc map[string]any
	if err := json.Unmarshal(cfgOff, &offDoc); err != nil {
		t.Fatalf("unmarshal TUN=false config: %v", err)
	}
	offRoute, _ := offDoc["route"].(map[string]any)
	offRules, _ := offRoute["rules"].([]any)
	if len(offRules) != 1 {
		t.Fatalf("expected 1 rule when TUN=false (both string and slice tun-in rules stripped), got %d", len(offRules))
	}

	appliedOnDisk, err := h.store.ReadApplied(added.ID)
	if err != nil {
		t.Fatalf("ReadApplied after TUN=false: %v", err)
	}
	assertHasCustomTUN("canonical applied on disk", appliedOnDisk)

	// 3. TUN = true: 再次开启时无损恢复原始 tun-in (route_address) 与全部 3 条路由规则。
	stOn2, err := h.svc.SetTUNEnabled(ctx, true)
	if err != nil {
		t.Fatalf("SetTUNEnabled(true) roundtrip: %v", err)
	}
	if !stOn2.TUNEnabled {
		t.Fatalf("expected TUNEnabled=true after roundtrip, got false")
	}

	h.handler.mu.Lock()
	cfgOn2 := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	assertHasCustomTUN("roundtrip TUN=true", cfgOn2)
}

func TestKiteServiceSettingsLogsAndUninstall(t *testing.T) {
	t.Parallel()

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	t.Cleanup(subSrv.Close)

	fetcher := subscription.NewFetcher(subSrv.Client())
	h := newTestHarness(t, fetcher)
	ctx := context.Background()

	// 1. Check initial AppState version & Settings defaults.
	appState, err := h.svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if appState.Version != DefaultVersion {
		t.Fatalf("AppState.Version = %q, want %s", appState.Version, DefaultVersion)
	}
	if appState.SystemProxyEnabled {
		t.Fatalf("expected initial SystemProxyEnabled=false")
	}

	settings, err := h.svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings.Version != DefaultVersion || settings.MixedPort != 1088 || settings.Theme != "system" || settings.Language != "system" || settings.LogLevel != "error" {
		t.Fatalf("unexpected initial settings: %+v", settings)
	}

	// 2. Start Core so proxy setting changes trigger reload with local overrides.
	added, err := h.svc.AddSubscription(ctx, "Primary", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, added.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}

	// 3. UpdateSettings applies theme, launchAtLogin, logLevel, mixedPort, systemProxyEnabled, allowLan, mode.
	themeDark := "dark"
	langZH := "zh"
	loginOn := true
	autoStart := true
	sysProxyOn := true
	allowLANOn := true
	port := 7891
	modeGlobalVal := "global"
	levelDebug := "debug"
	updated, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{
		Theme:              &themeDark,
		Language:           &langZH,
		LaunchAtLogin:      &loginOn,
		AutoStartProxy:     &autoStart,
		SystemProxyEnabled: &sysProxyOn,
		AllowLAN:           &allowLANOn,
		MixedPort:          &port,
		Mode:               &modeGlobalVal,
		LogLevel:           &levelDebug,
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if updated.Theme != "dark" || updated.Language != "zh" || !updated.LaunchAtLogin || !updated.AutoStartProxy || !updated.SystemProxyEnabled || !updated.AllowLAN || updated.MixedPort != 7891 || updated.Mode != "global" || updated.LogLevel != "debug" {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
	if h.desktop.setLoginCalls != 1 {
		t.Fatalf("expected SetOpenAtLogin called once, got %d", h.desktop.setLoginCalls)
	}
	if len(h.desktop.themes) != 1 || h.desktop.themes[0] != "dark" {
		t.Fatalf("expected SetThemeSource(dark), got %v", h.desktop.themes)
	}
	if gotLevel, _ := h.appliedLevel.Load().(string); gotLevel != "debug" {
		t.Fatalf("expected SetLogLevel(debug), got %q", gotLevel)
	}
	if h.handler.reloadCalls != 1 {
		t.Fatalf("expected Core reload after proxy settings changed, got reloadCalls=%d", h.handler.reloadCalls)
	}

	// Verify lastConfig sent to Helper has overridden mixed port & set_system_proxy.
	var runtimeDoc map[string]any
	if err := json.Unmarshal(h.handler.lastConfig, &runtimeDoc); err != nil {
		t.Fatalf("unmarshal lastConfig: %v", err)
	}
	inbounds, _ := runtimeDoc["inbounds"].([]any)
	mixedObj, _ := inbounds[0].(map[string]any)
	if mixedObj["set_system_proxy"] != true || mixedObj["listen"] != "0.0.0.0" || int(mixedObj["listen_port"].(float64)) != 7891 {
		t.Fatalf("expected mixed inbound overridden with set_system_proxy=true listen=0.0.0.0 port=7891, got %+v", mixedObj)
	}

	// 4. SetSystemProxyEnabled(false) reloads Core and updates status.
	sysOffStatus, err := h.svc.SetSystemProxyEnabled(ctx, false)
	if err != nil {
		t.Fatalf("SetSystemProxyEnabled(false): %v", err)
	}
	if sysOffStatus.SystemProxyEnabled {
		t.Fatalf("expected SystemProxyEnabled=false")
	}
	if h.handler.reloadCalls != 2 {
		t.Fatalf("expected reloadCalls=2 after SetSystemProxyEnabled, got %d", h.handler.reloadCalls)
	}

	// 5. RecentLogs & OpenLogDir & UninstallHelper.
	if err := os.MkdirAll(h.logDir, 0o755); err != nil {
		t.Fatalf("mkdir logDir: %v", err)
	}
	if err := os.WriteFile(h.guiLogPath, []byte("gui-1\ngui-2\ngui-3\n"), 0o644); err != nil {
		t.Fatalf("write gui log: %v", err)
	}
	guiLines, err := h.svc.RecentLogs(ctx, "gui", 2)
	if err != nil {
		t.Fatalf("RecentLogs(gui): %v", err)
	}
	if len(guiLines) != 2 || guiLines[0] != "gui-2" || guiLines[1] != "gui-3" {
		t.Fatalf("unexpected gui logs: %v", guiLines)
	}
	helperLines, err := h.svc.RecentLogs(ctx, "helper", 10)
	if err != nil || len(helperLines) != 0 {
		t.Fatalf("RecentLogs(helper missing) = (%v, %v), want empty", helperLines, err)
	}
	if _, err := h.svc.RecentLogs(ctx, "unknown", 10); !errors.Is(err, ErrInvalidLogSource) {
		t.Fatalf("RecentLogs(unknown) err = %v, want %v", err, ErrInvalidLogSource)
	}

	if err := h.svc.OpenLogDir(ctx); err != nil {
		t.Fatalf("OpenLogDir: %v", err)
	}
	if len(h.desktop.openedLogDirs) != 1 || h.desktop.openedLogDirs[0] != h.logDir {
		t.Fatalf("unexpected openedLogDirs: %v", h.desktop.openedLogDirs)
	}

	if err := h.svc.UninstallHelper(ctx); err != nil {
		t.Fatalf("UninstallHelper: %v", err)
	}
	if h.uninstallCnt.Load() != 1 {
		t.Fatalf("expected UninstallFn called once, got %d", h.uninstallCnt.Load())
	}
}
