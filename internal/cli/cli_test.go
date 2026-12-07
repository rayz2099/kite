package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/profile"
)

func TestShouldRunCLI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "empty launches gui", args: nil, want: false},
		{name: "gui flags only launch gui", args: []string{"--socket", "/tmp/a.sock", "--data-dir", "/tmp/d"}, want: false},
		{name: "subcommand runs cli", args: []string{"status"}, want: true},
		{name: "flag then subcommand runs cli", args: []string{"-o", "json", "status"}, want: true},
		{name: "help flag runs cli", args: []string{"--help"}, want: true},
		{name: "short help runs cli", args: []string{"-h"}, want: true},
		{name: "version flag runs cli", args: []string{"--version"}, want: true},
		{name: "short version runs cli", args: []string{"-v"}, want: true},
		{name: "completion runs cli", args: []string{"completion", "fish"}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ShouldRunCLI(tc.args); got != tc.want {
				t.Fatalf("ShouldRunCLI(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

type mockHelperState struct {
	mu           sync.Mutex
	running      bool
	tunEnabled   bool
	mode         string
	selectedNode string
	groups       []ipc.PolicyGroup
}

type noopSysProxy struct {
	enabled bool
	host    string
	port    int
}

func (s *noopSysProxy) Apply(_ context.Context, enabled bool, host string, port int) error {
	s.enabled = enabled
	s.host = host
	s.port = port
	return nil
}

type cliTestEnv struct {
	t       *testing.T
	dataDir string
	opts    Options
	mock    *mockHelperState
}

func newCLITestEnv(t *testing.T) *cliTestEnv {
	t.Helper()

	dataDir := t.TempDir()
	logDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatalf("mkdir log dir: %v", err)
	}
	helperLog := filepath.Join(logDir, "kite-helper.log")
	guiLog := filepath.Join(logDir, "kite.log")
	_ = os.WriteFile(helperLog, []byte("line-1 helper ok\nline-2 ready\n"), 0o644)
	_ = os.WriteFile(guiLog, []byte("gui-line-1 ok\n"), 0o644)

	mock := &mockHelperState{
		mode:         "rule",
		selectedNode: "hk-01",
		groups: []ipc.PolicyGroup{
			{
				Tag:  "proxy-out",
				Type: "selector",
				Now:  "hk-01",
				All:  []string{"url-test-out", "hk-01", "direct-out"},
				Delays: map[string]uint16{
					"hk-01": 45,
				},
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ipc.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ipc.HealthResponse{Version: "0.0.7"})
	})
	mux.HandleFunc("GET "+ipc.PathStatus, func(w http.ResponseWriter, _ *http.Request) {
		mock.mu.Lock()
		resp := ipc.StatusResponse{
			Running:    mock.running,
			TUNEnabled: mock.tunEnabled,
			Mode:       mock.mode,
		}
		mock.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("POST "+ipc.PathCoreValidate, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST "+ipc.PathCoreStart, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.StartRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		mock.mu.Lock()
		mock.running = true
		mock.tunEnabled = strings.Contains(string(body.ConfigJSON), `"tun-in"`)
		mock.mu.Unlock()
		_ = json.NewEncoder(w).Encode(ipc.StatusResponse{Running: true, TUNEnabled: mock.tunEnabled, Mode: mock.mode})
	})
	mux.HandleFunc("POST "+ipc.PathCoreStop, func(w http.ResponseWriter, _ *http.Request) {
		mock.mu.Lock()
		mock.running = false
		mock.mu.Unlock()
		_ = json.NewEncoder(w).Encode(ipc.StatusResponse{Running: false, Mode: mock.mode})
	})
	mux.HandleFunc("POST "+ipc.PathCoreReload, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.StartRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		mock.mu.Lock()
		mock.tunEnabled = strings.Contains(string(body.ConfigJSON), `"tun-in"`)
		mock.mu.Unlock()
		_ = json.NewEncoder(w).Encode(ipc.StatusResponse{Running: true, TUNEnabled: mock.tunEnabled, Mode: mock.mode})
	})
	mux.HandleFunc("PUT "+ipc.PathMode, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.ModeRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		mock.mu.Lock()
		mock.mode = body.Mode
		mock.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET "+ipc.PathPolicies, func(w http.ResponseWriter, _ *http.Request) {
		mock.mu.Lock()
		groups := append([]ipc.PolicyGroup(nil), mock.groups...)
		mock.mu.Unlock()
		_ = json.NewEncoder(w).Encode(groups)
	})
	mux.HandleFunc("PUT "+ipc.PathPoliciesSelect, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.SelectRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		mock.mu.Lock()
		mock.selectedNode = body.Outbound
		mock.groups[0].Now = body.Outbound
		mock.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST "+ipc.PathPoliciesTest, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.URLTestRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		delays := map[string]uint16{"hk-01": 38}
		if body.Outbound != "" {
			delays = map[string]uint16{body.Outbound: 42}
		}
		_ = json.NewEncoder(w).Encode(ipc.URLTestResponse{Delays: delays})
	})
	mux.HandleFunc("GET "+ipc.PathActivity, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ipc.ActivityResponse{
			Running:      true,
			DownloadRate: 2048,
			UploadRate:   1024,
			Connections: []ipc.ConnectionSummary{
				{ID: "c1", Host: "example.com", Network: "tcp", Outbound: "proxy-out"},
			},
		})
	})
	mux.HandleFunc("POST "+ipc.PathRouteMatch, func(w http.ResponseWriter, req *http.Request) {
		var body ipc.RouteMatchRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(ipc.RouteMatchResponse{
			Target:      body.Target,
			Host:        body.Target,
			Port:        body.Port,
			Network:     body.Network,
			Mode:        mock.mode,
			MatchedRule: "final",
			Action:      "route",
			Outbound:    "proxy-out",
			Chain:       []string{"proxy-out", "hk-01"},
			ResolvedIPs: []string{"93.184.216.34"},
			ElapsedMs:   2,
		})
	})

	sockDir, err := os.MkdirTemp("/tmp", "kc-*")
	if err != nil {
		t.Fatalf("mkdir short sock dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(sockDir)
	})
	sockPath := filepath.Join(sockDir, "h.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix sock: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	opts := Options{
		Version:        "0.0.7",
		DefaultSocket:  sockPath,
		DefaultDataDir: dataDir,
		ServiceFactory: func(cfg RuntimeConfig) (*app.KiteService, io.Closer, error) {
			store, err := profile.NewStore(cfg.DataDir)
			if err != nil {
				return nil, nil, err
			}
			client := ipc.NewClient(cfg.SocketAddr)
			svc, err := app.NewKiteService(app.Config{
				IPCClient:     client,
				Store:         store,
				Logger:        slog.New(slog.DiscardHandler),
				Version:       cfg.Version,
				SystemProxy:   &noopSysProxy{},
				LogDir:        logDir,
				GUILogPath:    guiLog,
				HelperLogPath: helperLog,
				IsInstalled:   func() bool { return true },
			})
			if err != nil {
				client.CloseIdleConnections()
				return nil, nil, err
			}
			return svc, closerFunc(func() error {
				client.CloseIdleConnections()
				return nil
			}), nil
		},
	}

	return &cliTestEnv{
		t:       t,
		dataDir: dataDir,
		opts:    opts,
		mock:    mock,
	}
}

func (e *cliTestEnv) run(args ...string) (string, error) {
	e.t.Helper()
	var stdout, stderr bytes.Buffer
	opts := e.opts
	opts.Stdout = &stdout
	opts.Stderr = &stderr
	err := Execute(args, opts)
	return stdout.String(), err
}

func TestCLIWorkflowEndToEnd(t *testing.T) {
	t.Parallel()

	env := newCLITestEnv(t)

	// 准备本地极简 sing-box 订阅文件。
	subFile := filepath.Join(t.TempDir(), "kite.json")
	subPayload := `{"outbounds":[{"tag":"proxy-out","type":"selector","outbounds":["hk-01","direct-out"]},{"tag":"direct-out","type":"direct"},{"tag":"hk-01","type":"shadowsocks","server":"hk.example.com","server_port":8388,"method":"aes-256-gcm","password":"secret"}]}`
	if err := os.WriteFile(subFile, []byte(subPayload), 0o600); err != nil {
		t.Fatalf("write sub file: %v", err)
	}

	// 1. 订阅添加、应用并启动核心（同时覆盖 JSON 输出）。
	addOut, err := env.run("-o", "json", "sub", "add", "--name", "kite", "--file", subFile)
	if err != nil {
		t.Fatalf("sub add failed: %v", err)
	}
	var added app.SubscriptionItem
	if err := json.Unmarshal([]byte(addOut), &added); err != nil {
		t.Fatalf("unmarshal sub add: %v\n%s", err, addOut)
	}
	if added.ID == "" || added.NodeCount != 3 {
		t.Fatalf("unexpected added subscription: %+v", added)
	}

	if _, err := env.run("sub", "apply", added.ID); err != nil {
		t.Fatalf("sub apply failed: %v", err)
	}

	// 校验变更操作会写入 .gui-reload 触发文件。
	if _, err := os.Stat(filepath.Join(env.dataDir, ReloadTriggerFile)); err != nil {
		t.Fatalf("expected %s to exist after mutating CLI command: %v", ReloadTriggerFile, err)
	}

	// 2. status / mode / tun / sysproxy / restart / stop / start。
	statusOut, err := env.run("-o", "json", "status")
	if err != nil {
		t.Fatalf("status json failed: %v", err)
	}
	var st app.AppState
	if err := json.Unmarshal([]byte(statusOut), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !st.Core.Running || st.Core.ActiveProfileID != added.ID {
		t.Fatalf("expected running core with profile %s, got %+v", added.ID, st.Core)
	}

	if _, err := env.run("mode", "global"); err != nil {
		t.Fatalf("mode global failed: %v", err)
	}
	if _, err := env.run("tun", "off"); err != nil {
		t.Fatalf("tun off failed: %v", err)
	}
	if _, err := env.run("sysproxy", "on"); err != nil {
		t.Fatalf("sysproxy on failed: %v", err)
	}
	if _, err := env.run("restart"); err != nil {
		t.Fatalf("restart failed: %v", err)
	}
	if _, err := env.run("stop"); err != nil {
		t.Fatalf("stop failed: %v", err)
	}
	if _, err := env.run("start"); err != nil {
		t.Fatalf("start failed: %v", err)
	}

	// 3. policy 组查看、切换与测速。
	policyOut, err := env.run("policy", "list")
	if err != nil || !strings.Contains(policyOut, "proxy-out") {
		t.Fatalf("policy list failed: err=%v out=%q", err, policyOut)
	}
	if _, err := env.run("policy", "select", "proxy-out", "hk-01"); err != nil {
		t.Fatalf("policy select failed: %v", err)
	}
	if _, err := env.run("policy", "test", "proxy-out"); err != nil {
		t.Fatalf("policy test group failed: %v", err)
	}
	if _, err := env.run("policy", "test", "--outbound", "hk-01"); err != nil {
		t.Fatalf("policy test outbound failed: %v", err)
	}

	// 4. rule 预设、增删改查、测试与重置。
	if _, err := env.run("rule", "preset", "--ad-block=true"); err != nil {
		t.Fatalf("rule preset failed: %v", err)
	}
	if _, err := env.run("rule", "add", "--id", "r1", "--type", "domain_suffix", "--value", "example.org", "--action", "proxy"); err != nil {
		t.Fatalf("rule add failed: %v", err)
	}
	ruleTestOut, err := env.run("-o", "json", "rule", "test", "example.com", "--port", "443", "--network", "tcp")
	if err != nil || !strings.Contains(ruleTestOut, `"outbound": "proxy-out"`) {
		t.Fatalf("rule test failed: err=%v out=%q", err, ruleTestOut)
	}
	if _, err := env.run("rule", "delete", "r1"); err != nil {
		t.Fatalf("rule delete failed: %v", err)
	}
	if _, err := env.run("rule", "reset"); err != nil {
		t.Fatalf("rule reset failed: %v", err)
	}

	// 5. dns 配置与静态 hosts。
	if _, err := env.run("dns", "set", "--strategy", "ipv4_only"); err != nil {
		t.Fatalf("dns set failed: %v", err)
	}
	if _, err := env.run("dns", "host-add", "dev.internal", "10.0.0.2"); err != nil {
		t.Fatalf("dns host-add failed: %v", err)
	}
	if _, err := env.run("dns", "host-delete", "dev.internal"); err != nil {
		t.Fatalf("dns host-delete failed: %v", err)
	}
	if _, err := env.run("dns", "reset"); err != nil {
		t.Fatalf("dns reset failed: %v", err)
	}

	// 6. ruleset / settings / activity / logs / helper status。
	if _, err := env.run("ruleset", "config", "--use-proxy=true"); err != nil {
		t.Fatalf("ruleset config failed: %v", err)
	}
	if _, err := env.run("settings", "set", "--allow-lan=true", "--mixed-port", "7890"); err != nil {
		t.Fatalf("settings set failed: %v", err)
	}
	actOut, err := env.run("activity")
	if err != nil || !strings.Contains(actOut, "example.com") {
		t.Fatalf("activity failed: err=%v out=%q", err, actOut)
	}
	logOut, err := env.run("logs", "--source", "helper", "--limit", "10")
	if err != nil || !strings.Contains(logOut, "line-2 ready") {
		t.Fatalf("logs failed: err=%v out=%q", err, logOut)
	}
	helperOut, err := env.run("-o", "json", "helper", "status")
	if err != nil || !strings.Contains(helperOut, `"version": "0.0.7"`) {
		t.Fatalf("helper status failed: err=%v out=%q", err, helperOut)
	}
}
