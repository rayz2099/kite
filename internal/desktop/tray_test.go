package desktop

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/egoist/mygo"

	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/profile"
)

type fakeTrayTarget struct {
	mu      sync.Mutex
	title   string
	toolTip string
	menu    *mygo.Menu
}

func (f *fakeTrayTarget) SetTitle(title string) {
	f.mu.Lock()
	f.title = title
	f.mu.Unlock()
}

func (f *fakeTrayTarget) SetToolTip(tip string) {
	f.mu.Lock()
	f.toolTip = tip
	f.mu.Unlock()
}

func (f *fakeTrayTarget) SetMenu(menu *mygo.Menu) {
	f.mu.Lock()
	f.menu = menu
	f.mu.Unlock()
}

func (f *fakeTrayTarget) Destroy() {}

func (f *fakeTrayTarget) state() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.title, f.toolTip
}

type fakeTrayIPC struct {
	mu         sync.Mutex
	running    bool
	tunEnabled bool
	mode       string
	activity   ipc.ActivityResponse
}

func newTrayTestService(t *testing.T, handler *fakeTrayIPC) *app.KiteService {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ipc.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ipc.HealthResponse{Version: "0.0.7"})
	})
	mux.HandleFunc("GET "+ipc.PathStatus, func(w http.ResponseWriter, _ *http.Request) {
		handler.mu.Lock()
		resp := ipc.StatusResponse{
			Running:    handler.running,
			TUNEnabled: handler.tunEnabled,
			Mode:       handler.mode,
		}
		handler.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET "+ipc.PathActivity, func(w http.ResponseWriter, _ *http.Request) {
		handler.mu.Lock()
		resp := handler.activity
		handler.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET "+ipc.PathPolicies, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]ipc.PolicyGroup{})
	})

	sockDir, err := os.MkdirTemp("/tmp", "kt-*")
	if err != nil {
		t.Fatalf("mkdir short socket dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(sockDir)
	})
	sockPath := filepath.Join(sockDir, "h.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})

	store, err := profile.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	client := ipc.NewClient(sockPath)
	t.Cleanup(client.CloseIdleConnections)

	svc, err := app.NewKiteService(app.Config{
		IPCClient:   client,
		Store:       store,
		Version:     "0.0.7",
		IsInstalled: func() bool { return true },
	})
	if err != nil {
		t.Fatalf("NewKiteService: %v", err)
	}
	return svc
}

func TestTraySpeedUpdatesTitleTooltipAndMenuStatus(t *testing.T) {
	t.Parallel()

	handler := &fakeTrayIPC{
		running:    true,
		tunEnabled: true,
		mode:       "rule",
		activity: ipc.ActivityResponse{
			Running:      true,
			DownloadRate: 1258291, // ~1.2M
			UploadRate:   307200,  // 300K
		},
	}
	svc := newTrayTestService(t, handler)
	fakeTray := &fakeTrayTarget{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	showOn := true
	if _, err := svc.UpdateSettings(ctx, app.UpdateSettingsRequest{ShowTraySpeed: &showOn}); err != nil {
		t.Fatalf("UpdateSettings(ShowTraySpeed=true): %v", err)
	}

	ctrl := &TrayController{
		tray:   fakeTray,
		svc:    svc,
		logger: slog.New(slog.DiscardHandler),
		ctx:    ctx,
		cancel: cancel,
	}

	ctrl.Refresh(ctx)
	title, tip := fakeTray.state()
	wantSpeed := "↓1.2M ↑300K"
	if title != wantSpeed {
		t.Fatalf("tray title = %q, want %q", title, wantSpeed)
	}
	if tip != "Kite · "+wantSpeed {
		t.Fatalf("tray tooltip = %q, want %q", tip, "Kite · "+wantSpeed)
	}
	wantMenuStatus := "Status: Running · TUN · Rule · " + wantSpeed
	if ctrl.statusItem == nil || ctrl.statusItem.Label != wantMenuStatus {
		t.Fatalf("status menu label = %q, want %q", ctrl.statusItem.Label, wantMenuStatus)
	}

	// 关闭 ShowTraySpeed 后，应恢复默认标题、悬浮提示与无网速的菜单状态项。
	showOff := false
	if _, err := svc.UpdateSettings(ctx, app.UpdateSettingsRequest{ShowTraySpeed: &showOff}); err != nil {
		t.Fatalf("UpdateSettings(ShowTraySpeed=false): %v", err)
	}
	ctrl.updateSpeedTitle(ctx)
	title, tip = fakeTray.state()
	if title != "" {
		t.Fatalf("tray title when ShowTraySpeed=false = %q, want empty", title)
	}
	if tip != "Kite" {
		t.Fatalf("tray tooltip when ShowTraySpeed=false = %q, want %q", tip, "Kite")
	}
	if ctrl.statusItem.Label != "Status: Running · TUN · Rule" {
		t.Fatalf("status menu label when ShowTraySpeed=false = %q, want %q", ctrl.statusItem.Label, "Status: Running · TUN · Rule")
	}

	// 重新开启 ShowTraySpeed 并在 Core 停止后，应同样恢复默认标题与悬浮提示。
	if _, err := svc.UpdateSettings(ctx, app.UpdateSettingsRequest{ShowTraySpeed: &showOn}); err != nil {
		t.Fatalf("UpdateSettings(ShowTraySpeed=true): %v", err)
	}
	handler.mu.Lock()
	handler.running = false
	handler.activity.Running = false
	handler.mu.Unlock()

	ctrl.Refresh(ctx)
	title, tip = fakeTray.state()
	if title != "" {
		t.Fatalf("tray title when stopped = %q, want empty", title)
	}
	if tip != "Kite" {
		t.Fatalf("tray tooltip when stopped = %q, want %q", tip, "Kite")
	}
	if ctrl.statusItem.Label != "Status: Core Stopped" {
		t.Fatalf("status menu label when stopped = %q, want %q", ctrl.statusItem.Label, "Status: Core Stopped")
	}
}

func TestTrayPolicyGroupInlineLatency(t *testing.T) {
	t.Parallel()

	ctrl := &TrayController{}
	item := ctrl.buildPolicyGroupItem(app.PolicyGroup{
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

func TestFormatTraySpeed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		download int64
		upload   int64
		want     string
	}{
		{name: "zero rates", download: 0, upload: 0, want: "↓0B ↑0B"},
		{name: "negative clamped to zero", download: -10, upload: -5, want: "↓0B ↑0B"},
		{name: "bytes", download: 512, upload: 64, want: "↓512B ↑64B"},
		{name: "kilobytes", download: 42 * 1024, upload: 8 * 1024, want: "↓42K ↑8K"},
		{name: "megabytes decimal", download: 1258291, upload: 300 * 1024, want: "↓1.2M ↑300K"},
		{name: "megabytes double digit", download: 15 * 1024 * 1024, upload: 2 * 1024 * 1024, want: "↓15M ↑2.0M"},
		{name: "gigabytes", download: 2 * 1024 * 1024 * 1024, upload: 1024 * 1024, want: "↓2.0G ↑1.0M"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := formatTraySpeed(tc.download, tc.upload)
			if got != tc.want {
				t.Fatalf("formatTraySpeed(%d, %d) = %q, want %q", tc.download, tc.upload, got, tc.want)
			}
		})
	}
}
