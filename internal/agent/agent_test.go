package agent

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/rule"
)

type fakeBackend struct {
	mu          sync.Mutex
	running     bool
	mode        string
	allowLAN    bool
	mitmEnabled bool
	mitmPaused  bool
	cleared     int
	rules       rule.Config
	entries     []mitm.Entry
	rewrites    []mitm.RewriteRule
	scopes      []mitm.Scope
	onboarding  mitm.OnboardingInfo
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		running: true,
		mode:    "rule",
		rules:   rule.DefaultConfig(),
		entries: []mitm.Entry{
			{
				ID:                  "cap-1",
				Complete:            true,
				Scheme:              "https",
				Host:                "api.example.com",
				Method:              "POST",
				Path:                "/v1/login",
				Status:              200,
				ClientIP:            "192.168.1.88",
				ProcessName:         "WeChat",
				RequestHeaders:      map[string][]string{"Authorization": {"Bearer secret-token"}, "User-Agent": {"WeChat/8"}},
				ResponseHeaders:     map[string][]string{"Set-Cookie": {"sid=xyz"}, "Content-Type": {"application/json"}},
				ResponseTrailers:    map[string][]string{"grpc-status": {"0"}},
				DecodedRequestBody:  strings.Repeat("a", 2048),
				DecodedResponseBody: `{"ok":true}`,
			},
		},
	}
}

func (f *fakeBackend) Version() string { return "0.0.9-test" }

func (f *fakeBackend) Status(_ context.Context) (StatusSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return StatusSnapshot{
		Version:         "0.0.9-test",
		Running:         f.running,
		HelperInstalled: true,
		HelperRunning:   true,
		Mode:            f.mode,
		AllowLAN:        f.allowLAN,
		MixedPort:       1088,
		LANIPs:          []string{"192.168.1.10"},
	}, nil
}

func (f *fakeBackend) SetCoreRunning(ctx context.Context, running bool) (StatusSnapshot, error) {
	f.mu.Lock()
	f.running = running
	f.mu.Unlock()
	return f.Status(ctx)
}

func (f *fakeBackend) SetMode(ctx context.Context, mode string) (StatusSnapshot, error) {
	f.mu.Lock()
	f.mode = mode
	f.mu.Unlock()
	return f.Status(ctx)
}

func (f *fakeBackend) SetAllowLAN(ctx context.Context, enabled bool) (StatusSnapshot, error) {
	f.mu.Lock()
	f.allowLAN = enabled
	f.mu.Unlock()
	return f.Status(ctx)
}

func (f *fakeBackend) Activity(_ context.Context) (ActivitySummary, error) {
	return ActivitySummary{Running: true, ActiveConnections: 2}, nil
}

func (f *fakeBackend) PolicyGroups(_ context.Context) ([]PolicyGroupInfo, error) {
	return []PolicyGroupInfo{{Tag: "Proxy", Type: "selector", Now: "HK-01", All: []string{"HK-01", "JP-01"}}}, nil
}

func (f *fakeBackend) SelectOutbound(_ context.Context, _, _ string) error { return nil }
func (f *fakeBackend) TestGroupLatency(_ context.Context, _ string) (map[string]uint16, error) {
	return map[string]uint16{"HK-01": 42}, nil
}

func (f *fakeBackend) RuleConfig(_ context.Context) (rule.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rules, nil
}

func (f *fakeBackend) UpdateRuleConfig(_ context.Context, cfg rule.Config) (rule.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range cfg.CustomRules {
		if cfg.CustomRules[i].ID == "" {
			cfg.CustomRules[i].ID = "rule-auto"
		}
	}
	f.rules = cfg
	return f.rules, nil
}

func (f *fakeBackend) MatchRoute(_ context.Context, target string, port uint16, network string) (RouteDiagResult, error) {
	return RouteDiagResult{Target: target, Host: target, Port: port, Network: network, MatchedRule: "DOMAIN-SUFFIX,example.com", Action: "proxy", Outbound: "Proxy"}, nil
}

func (f *fakeBackend) MITMStatus(_ context.Context) (MITMSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return MITMSnapshot{
		Enabled:      f.mitmEnabled,
		Paused:       f.mitmPaused,
		CoreRunning:  f.running,
		CATrusted:    true,
		Scopes:       f.scopes,
		Rewrites:     f.rewrites,
		CaptureCount: len(f.entries),
		Onboarding:   f.onboarding,
	}, nil
}

func (f *fakeBackend) SetMITMEnabled(ctx context.Context, enabled bool) (MITMSnapshot, error) {
	f.mu.Lock()
	f.mitmEnabled = enabled
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) SetMITMPaused(ctx context.Context, paused bool) (MITMSnapshot, error) {
	f.mu.Lock()
	f.mitmPaused = paused
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) ClearMITMCaptures(_ context.Context) error {
	f.mu.Lock()
	f.cleared++
	f.mu.Unlock()
	return nil
}

func (f *fakeBackend) ListMITMCaptures(_ context.Context, _ mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return mitm.CaptureListResult{
		Total: len(f.entries),
		Items: []mitm.EntrySummary{{ID: "cap-1", Host: "api.example.com", Method: "POST", Path: "/v1/login", Status: 200}},
	}, nil
}

func (f *fakeBackend) GetMITMCaptureDetail(_ context.Context, _ string) (mitm.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.entries[0], nil
}

func (f *fakeBackend) ExportMITMCURL(_ context.Context, _ string) (string, error) {
	return `curl -X POST 'https://api.example.com/v1/login' -H 'Authorization: Bearer secret-token' -H 'User-Agent: WeChat/8'`, nil
}

func (f *fakeBackend) ExportMITMHAR(_ context.Context, _ mitm.CaptureFilter) (string, error) {
	return `{"log":{"version":"1.2","entries":[{"request":{"headers":[{"name":"Cookie","value":"a=b"},{"name":"Host","value":"api.example.com"}]}}]}}`, nil
}

func (f *fakeBackend) AddMITMScope(ctx context.Context, s mitm.Scope) (MITMSnapshot, error) {
	f.mu.Lock()
	f.scopes = append(f.scopes, s)
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) RemoveMITMScope(ctx context.Context, id string) (MITMSnapshot, error) {
	f.mu.Lock()
	f.scopes = nil
	_ = id
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) AddMITMRewrite(ctx context.Context, r mitm.RewriteRule) (MITMSnapshot, error) {
	f.mu.Lock()
	f.rewrites = append(f.rewrites, r)
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) UpdateMITMRewrite(ctx context.Context, _ mitm.RewriteRule) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) RemoveMITMRewrite(ctx context.Context, _ string) (MITMSnapshot, error) {
	f.mu.Lock()
	f.rewrites = nil
	f.mu.Unlock()
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) ToggleMITMRewrite(ctx context.Context, _ string, _ bool) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) SetMITMSkipMediaBody(ctx context.Context, _ bool) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) AddMITMGroup(ctx context.Context, _ mitm.Group) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) UpdateMITMGroup(ctx context.Context, _ mitm.Group) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) RemoveMITMGroup(ctx context.Context, _ string) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) ToggleMITMGroup(ctx context.Context, _ string, _ bool) (MITMSnapshot, error) {
	return f.MITMStatus(ctx)
}

func (f *fakeBackend) StartMITMOnboarding(_ context.Context) (mitm.OnboardingInfo, error) {
	f.mu.Lock()
	f.onboarding = mitm.OnboardingInfo{Running: true, CertURL: "http://192.168.1.10:19000/ca.crt"}
	f.mu.Unlock()
	return f.onboarding, nil
}

func (f *fakeBackend) StopMITMOnboarding(_ context.Context) error {
	f.mu.Lock()
	f.onboarding = mitm.OnboardingInfo{}
	f.mu.Unlock()
	return nil
}

func (f *fakeBackend) ListAndroidMITMDevices(_ context.Context) ([]mitm.AndroidDevice, error) {
	return []mitm.AndroidDevice{{Serial: "emulator-5554", State: "device", IsEmulator: true, SDKInt: 34, RootMode: "adbd"}}, nil
}

func (f *fakeBackend) SetupAndroidMITM(_ context.Context, opts mitm.AndroidSetupOptions) (mitm.AndroidSetupResult, error) {
	return mitm.AndroidSetupResult{
		Device:           mitm.AndroidDevice{Serial: opts.Serial, State: "device"},
		Mode:             opts.Mode,
		ProxyAddress:     "127.0.0.1:1088",
		ReverseActive:    opts.Mode == "usb",
		SystemCAInjected: opts.InjectSystemCA,
		SystemCAMethod:   "tmpfs_apex",
	}, nil
}

func (f *fakeBackend) CleanupAndroidMITM(_ context.Context, _ string) error {
	return nil
}

func (f *fakeBackend) PatchAndroidMITMAPK(_ context.Context, opts mitm.AndroidPatchAPKOptions) (mitm.AndroidPatchAPKResult, error) {
	return mitm.AndroidPatchAPKResult{
		Package:      opts.Package,
		InputAPK:     opts.APKPath,
		OutputAPK:    "/tmp/patched.apk",
		Installed:    opts.Install,
		CertEmbedded: true,
	}, nil
}

func TestConfigStoreLoadSaveRotate(t *testing.T) {
	t.Parallel()

	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	cfg, err := st.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.HTTPPort != DefaultHTTPPort || !cfg.RedactHeaders || cfg.AuthToken == "" {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	firstTok := cfg.AuthToken
	rotated, err := st.RotateToken()
	if err != nil {
		t.Fatalf("RotateToken() error = %v", err)
	}
	if rotated.AuthToken == "" || rotated.AuthToken == firstTok {
		t.Fatalf("expected new rotated token, got %q", rotated.AuthToken)
	}
}

func TestMCPPoliciesAndTools(t *testing.T) {
	t.Parallel()

	backend := newFakeBackend()
	cfg := DefaultConfig()
	cfg.AuthToken = "tok-123"
	cfg.MaxBodyBytes = 1024

	srv, err := NewMCPServer(backend, func() (Config, error) { return cfg, nil })
	if err != nil {
		t.Fatalf("NewMCPServer() error = %v", err)
	}

	// initialize & tools/list
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`
	initRespBytes, ok := srv.HandleJSONRPC(context.Background(), []byte(initReq))
	if !ok || !strings.Contains(string(initRespBytes), "kite-mcp") {
		t.Fatalf("unexpected initialize response: %s", string(initRespBytes))
	}

	// Notification yields no response.
	if _, hasResp := srv.HandleJSONRPC(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); hasResp {
		t.Fatal("expected notification to emit no response")
	}

	// Read detail verifies header redaction + body truncation.
	detailReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kite_mitm_detail","arguments":{"id":"cap-1"}}}`
	detailRespBytes, _ := srv.HandleJSONRPC(context.Background(), []byte(detailReq))
	detailStr := string(detailRespBytes)
	if strings.Contains(detailStr, "secret-token") || strings.Contains(detailStr, "sid=xyz") {
		t.Fatalf("sensitive headers leaked in detail response: %s", detailStr)
	}
	if !strings.Contains(detailStr, "[redacted]") || !strings.Contains(detailStr, "truncated") {
		t.Fatalf("expected redaction & truncation markers in detail response: %s", detailStr)
	}

	// cURL export also redacts Authorization when RedactHeaders=true.
	curlReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kite_mitm_export_curl","arguments":{"id":"cap-1"}}}`
	curlResp, _ := srv.HandleJSONRPC(context.Background(), []byte(curlReq))
	if strings.Contains(string(curlResp), "secret-token") {
		t.Fatalf("expected cURL Authorization redacted, got: %s", string(curlResp))
	}

	// Toggle MITM works when ReadOnly=false.
	toggleReq := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kite_mitm_toggle","arguments":{"enabled":true}}}`
	toggleResp, _ := srv.HandleJSONRPC(context.Background(), []byte(toggleReq))
	if strings.Contains(string(toggleResp), `"isError":true`) {
		t.Fatalf("expected write tool to succeed when readOnly=false: %s", string(toggleResp))
	}

	// ReadOnly blocks write tools cleanly.
	cfg.ReadOnly = true
	blockResp, _ := srv.HandleJSONRPC(context.Background(), []byte(toggleReq))
	if !strings.Contains(string(blockResp), `"isError":true`) || !strings.Contains(string(blockResp), "read-only") {
		t.Fatalf("expected read-only error on write tool: %s", string(blockResp))
	}
}

func TestHTTPServerAuthAndDispatch(t *testing.T) {
	t.Parallel()

	backend := newFakeBackend()
	srv, err := NewMCPServer(backend, func() (Config, error) {
		return DefaultConfig(), nil
	})
	if err != nil {
		t.Fatalf("NewMCPServer() error = %v", err)
	}

	httpSrv := NewHTTPServer(srv, func() string { return "secret-bearer" }, "0.0.9")

	// Unauthorized without bearer token
	req1 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	rec1 := httptest.NewRecorder()
	httpSrv.handleMCP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec1.Code)
	}

	// Authorized request returns 200
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req2.Header.Set("Authorization", "Bearer secret-bearer")
	rec2 := httptest.NewRecorder()
	httpSrv.handleMCP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"id":1`) {
		t.Fatalf("authorized response = (%d, %s)", rec2.Code, rec2.Body.String())
	}

	// Actual listener Start & Stop on ephemeral-safe local port
	if err := httpSrv.Start(0); err == nil {
		t.Fatal("expected Start(0) to reject invalid port")
	}
}

func TestSkillInstallAndUninstall(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatalf("mkdir .claude: %v", err)
	}

	targets := ListSkillTargets(home)
	if len(targets) != 4 {
		t.Fatalf("expected 4 skill targets, got %d", len(targets))
	}
	if !targets[0].Detected || targets[0].Installed {
		t.Fatalf("unexpected claude target initial state: %+v", targets[0])
	}

	installed, err := InstallSkill(home, "claude")
	if err != nil {
		t.Fatalf("InstallSkill(claude) error = %v", err)
	}
	if !installed.Installed || !installed.UpToDate {
		t.Fatalf("expected installed & upToDate, got %+v", installed)
	}
	content, err := os.ReadFile(installed.Path)
	if err != nil || !strings.Contains(string(content), "phone_connect") || !strings.Contains(string(content), "kite_mitm_captures") {
		t.Fatalf("installed SKILL.md missing expected Kite + Pinky instructions: %v", err)
	}

	uninstalled, err := UninstallSkill(home, "claude")
	if err != nil {
		t.Fatalf("UninstallSkill(claude) error = %v", err)
	}
	if uninstalled.Installed {
		t.Fatalf("expected uninstalled, got %+v", uninstalled)
	}
}

func TestMCPAndroidTools(t *testing.T) {
	t.Parallel()

	backend := newFakeBackend()
	cfg := DefaultConfig()
	cfg.AuthToken = "tok-android"
	srv, err := NewMCPServer(backend, func() (Config, error) { return cfg, nil })
	if err != nil {
		t.Fatalf("NewMCPServer() error = %v", err)
	}

	calls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kite_mitm_android_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kite_mitm_android_setup","arguments":{"serial":"emulator-5554","mode":"usb","inject_ca":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kite_mitm_android_cleanup","arguments":{"serial":"emulator-5554"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kite_mitm_android_patch_apk","arguments":{"serial":"ph1","package":"com.example.app","install":true}}}`,
	}
	wants := []string{"emulator-5554", "tmpfs_apex", "cleaned", "certEmbedded"}
	for i, req := range calls {
		resp, ok := srv.HandleJSONRPC(context.Background(), []byte(req))
		if !ok || !strings.Contains(string(resp), wants[i]) || strings.Contains(string(resp), `"isError":true`) {
			t.Fatalf("call %d resp = %s, want %q", i, string(resp), wants[i])
		}
	}
}
