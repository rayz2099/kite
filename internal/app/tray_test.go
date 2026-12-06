package app

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"github.com/egoist/mygo"

	"github.com/rayz2099/kite/internal/ipc"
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

func TestTraySpeedUpdatesTitleTooltipAndMenuStatus(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t, nil)
	h.handler.mu.Lock()
	h.handler.running = true
	h.handler.tunEnabled = true
	h.handler.mode = "rule"
	h.handler.activity = ipc.ActivityResponse{
		Running:      true,
		DownloadRate: 1258291, // ~1.2M
		UploadRate:   307200,  // 300K
	}
	h.handler.mu.Unlock()

	fakeTray := &fakeTrayTarget{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	showOn := true
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{ShowTraySpeed: &showOn}); err != nil {
		t.Fatalf("UpdateSettings(ShowTraySpeed=true): %v", err)
	}

	ctrl := &TrayController{
		tray:   fakeTray,
		svc:    h.svc,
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
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{ShowTraySpeed: &showOff}); err != nil {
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
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{ShowTraySpeed: &showOn}); err != nil {
		t.Fatalf("UpdateSettings(ShowTraySpeed=true): %v", err)
	}
	h.handler.mu.Lock()
	h.handler.running = false
	h.handler.activity.Running = false
	h.handler.mu.Unlock()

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
