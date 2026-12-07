package desktop

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/resources"
)

const (
	trayID            = "top.linran.kite.tray"
	trayActionTimeout = 10 * time.Second
	traySpeedInterval = time.Second
	traySpeedTimeout  = 2 * time.Second

	modeRule   = "rule"
	modeGlobal = "global"
	modeDirect = "direct"
)

// trayTarget 抽象原生系统托盘句柄，便于在不启动 GUI 事件循环的单元测试中验证标题、悬浮提示与菜单刷新。
type trayTarget interface {
	SetTitle(title string)
	SetToolTip(tip string)
	SetMenu(menu *mygo.Menu)
	Destroy()
}

var _ trayTarget = (*mygo.Tray)(nil)

// TrayController 托管系统托盘 / macOS 菜单栏的原生交互与菜单状态刷新。
type TrayController struct {
	tray       trayTarget
	svc        *app.KiteService
	logger     *slog.Logger
	showWindow func()
	quitUI     func()

	mu         sync.Mutex
	wg         sync.WaitGroup
	ctx        context.Context
	cancel     context.CancelFunc
	statusItem *mygo.MenuItem
	baseStatus string
}

// NewTrayController 创建系统托盘并绑定核心服务回调，供用户在不打开主窗口时快速切换代理状态。
func NewTrayController(
	parentCtx context.Context,
	svc *app.KiteService,
	logger *slog.Logger,
	showWindow func(),
	quitUI func(),
) (*TrayController, error) {
	if svc == nil {
		return nil, app.ErrInvalidConfig
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	opts := mygo.TrayOptions{
		ID:             trayID,
		Icon:           resources.TrayIconPNG,
		IconIsTemplate: true,
		Title:          "",
		ToolTip:        "Kite",
	}
	tray, err := mygo.NewTray(opts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create system tray: %w", err)
	}

	ctrl := &TrayController{
		tray:       tray,
		svc:        svc,
		logger:     logger,
		showWindow: showWindow,
		quitUI:     quitUI,
		ctx:        ctx,
		cancel:     cancel,
	}
	ctrl.RefreshAsync()
	ctrl.startSpeedLoop()
	return ctrl, nil
}

// RefreshAsync 在受控后台协程中拉取最新运行态并重建原生菜单，避免阻塞主线程或调用方。
func (t *TrayController) RefreshAsync() {
	t.mu.Lock()
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return
	}
	t.wg.Add(1)
	t.mu.Unlock()

	go func() {
		defer t.wg.Done()
		opCtx, cancel := context.WithTimeout(t.ctx, trayActionTimeout)
		defer cancel()
		t.Refresh(opCtx)
	}()
}

// Refresh 同步读取最新 AppState 并更新托盘标题与菜单项。
func (t *TrayController) Refresh(ctx context.Context) {
	state, err := t.svc.GetState(ctx)
	if err != nil {
		t.logger.ErrorContext(ctx, "refresh tray state", slog.Any("err", err))
		return
	}

	tip := formatTrayTitle(state.Core)
	menu, statusItem, baseStatus := t.buildMenu(state)
	t.mu.Lock()
	t.statusItem = statusItem
	t.baseStatus = baseStatus
	t.mu.Unlock()

	t.tray.SetToolTip(tip)
	t.tray.SetMenu(menu)
	t.updateSpeedTitle(ctx)
}

func (t *TrayController) startSpeedLoop() {
	t.mu.Lock()
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return
	}
	t.wg.Add(1)
	t.mu.Unlock()

	go func() {
		defer t.wg.Done()
		ticker := time.NewTicker(traySpeedInterval)
		defer ticker.Stop()

		for {
			select {
			case <-t.ctx.Done():
				return
			case <-ticker.C:
				opCtx, cancel := context.WithTimeout(t.ctx, traySpeedTimeout)
				t.updateSpeedTitle(opCtx)
				cancel()
			}
		}
	}()
}

func (t *TrayController) updateSpeedTitle(ctx context.Context) {
	t.mu.Lock()
	statusItem := t.statusItem
	baseStatus := t.baseStatus
	t.mu.Unlock()

	settings, err := t.svc.GetSettings(ctx)
	if err != nil || !settings.ShowTraySpeed {
		t.applyTraySpeed("", statusItem, baseStatus)
		return
	}

	snap, err := t.svc.Activity(ctx)
	if err != nil || !snap.Running {
		t.applyTraySpeed("", statusItem, baseStatus)
		return
	}
	speed := formatTraySpeed(snap.DownloadRate, snap.UploadRate)
	t.applyTraySpeed(speed, statusItem, baseStatus)
}

// applyTraySpeed 同步更新托盘内联标题、悬浮提示以及菜单顶部状态项；
// 在 Linux KDE StatusNotifierItem 默认隐藏内联文字时，悬浮提示与展开菜单仍可实时展示网速。
func (t *TrayController) applyTraySpeed(speed string, statusItem *mygo.MenuItem, baseStatus string) {
	if speed == "" {
		t.tray.SetTitle("")
		t.tray.SetToolTip("Kite")
		if statusItem != nil && baseStatus != "" {
			statusItem.SetLabel(baseStatus)
		}
		return
	}

	t.tray.SetTitle(speed)
	t.tray.SetToolTip(formatTraySpeedToolTip(speed))
	if statusItem != nil {
		statusItem.SetLabel(formatStatusWithSpeed(baseStatus, speed))
	}
}

// Close 取消所有未完成的托盘异步动作，等待协程退出并销毁原生托盘图标。
func (t *TrayController) Close() {
	t.cancel()
	t.wg.Wait()
	if t.tray != nil {
		t.tray.Destroy()
	}
}

func (t *TrayController) buildMenu(state app.AppState) (*mygo.Menu, *mygo.MenuItem, string) {
	items := make([]*mygo.MenuItem, 0, 12+len(state.Groups))

	statusLabel := formatStatusHeader(state.Core)
	statusItem := &mygo.MenuItem{
		ID:       "status",
		Label:    statusLabel,
		Disabled: true,
	}
	items = append(items, statusItem)

	items = append(items, &mygo.MenuItem{
		ID:    "open-dashboard",
		Label: "Open Dashboard",
		Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			if t.showWindow != nil {
				t.showWindow()
			}
		},
	})

	items = append(items, mygo.Separator())

	nextTUN := !state.Core.TUNEnabled
	items = append(items, &mygo.MenuItem{
		ID:       "toggle-tun",
		Label:    "TUN Proxy",
		Type:     mygo.MenuItemCheckbox,
		Checked:  state.Core.TUNEnabled,
		Disabled: !state.Core.HelperRunning,
		Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			t.runAction("toggle tun", func(ctx context.Context) error {
				_, err := t.svc.SetTUNEnabled(ctx, nextTUN)
				return err
			})
		},
	})

	nextSysProxy := !state.SystemProxyEnabled
	items = append(items, &mygo.MenuItem{
		ID:      "toggle-system-proxy",
		Label:   "System Proxy",
		Type:    mygo.MenuItemCheckbox,
		Checked: state.SystemProxyEnabled,
		Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			t.runAction("toggle system proxy", func(ctx context.Context) error {
				_, err := t.svc.SetSystemProxyEnabled(ctx, nextSysProxy)
				return err
			})
		},
	})

	modeItems := t.buildModeItems(state.Core.Mode)
	items = append(items, &mygo.MenuItem{
		ID:      "outbound-mode",
		Label:   "Outbound Mode",
		Type:    mygo.MenuItemSubmenu,
		Submenu: modeItems,
	})

	if len(state.Groups) > 0 {
		items = append(items, mygo.Separator())
		for _, grp := range state.Groups {
			items = append(items, t.buildPolicyGroupItem(grp))
		}
	}

	items = append(items, mygo.Separator())
	items = append(items, &mygo.MenuItem{
		ID:    "quit-ui",
		Label: "Quit Kite UI",
		ToolTip: "Close the interface while keeping Helper and Core running",
		Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			if t.quitUI != nil {
				t.quitUI()
			}
		},
	})

	return mygo.NewMenu(items), statusItem, statusLabel
}

func (t *TrayController) buildModeItems(currentMode string) []*mygo.MenuItem {
	modes := []struct {
		value string
		label string
	}{
		{value: modeRule, label: "Rule"},
		{value: modeGlobal, label: "Global"},
		{value: modeDirect, label: "Direct"},
	}

	items := make([]*mygo.MenuItem, 0, len(modes))
	for _, m := range modes {
		modeVal := m.value
		items = append(items, &mygo.MenuItem{
			ID:      "mode-" + modeVal,
			Label:   m.label,
			Type:    mygo.MenuItemRadio,
			Checked: strings.EqualFold(currentMode, modeVal),
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				t.runAction("set mode "+modeVal, func(ctx context.Context) error {
					_, err := t.svc.SetMode(ctx, modeVal)
					return err
				})
			},
		})
	}
	return items
}

func (t *TrayController) buildPolicyGroupItem(grp app.PolicyGroup) *mygo.MenuItem {
	subItems := make([]*mygo.MenuItem, 0, len(grp.All))
	isSelector := strings.EqualFold(grp.Type, "selector")

	for _, outTag := range grp.All {
		groupTag := grp.Tag
		nodeTag := outTag
		// 将延迟内联在单行 Label 中并留空 Subtitle，避免 macOS 原生菜单项高度翻倍。
		itemLabel := nodeTag
		if delay, ok := grp.Latencies[nodeTag]; ok && delay > 0 {
			itemLabel = fmt.Sprintf("%s · %d ms", nodeTag, delay)
		}

		subItems = append(subItems, &mygo.MenuItem{
			ID:       fmt.Sprintf("policy-%s-%s", groupTag, nodeTag),
			Label:    itemLabel,
			Type:     mygo.MenuItemRadio,
			Checked:  grp.Now == nodeTag,
			Disabled: !isSelector,
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				t.runAction("select outbound", func(ctx context.Context) error {
					return t.svc.SelectOutbound(ctx, groupTag, nodeTag)
				})
			},
		})
	}

	label := grp.Tag
	if grp.Now != "" {
		label = fmt.Sprintf("%s · %s", grp.Tag, grp.Now)
	}

	return &mygo.MenuItem{
		ID:      "group-" + grp.Tag,
		Label:   label,
		Type:    mygo.MenuItemSubmenu,
		Submenu: subItems,
	}
}

func (t *TrayController) runAction(name string, fn func(ctx context.Context) error) {
	t.mu.Lock()
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return
	}
	t.wg.Add(1)
	t.mu.Unlock()

	go func() {
		defer t.wg.Done()
		opCtx, cancel := context.WithTimeout(t.ctx, trayActionTimeout)
		defer cancel()
		if err := fn(opCtx); err != nil {
			t.logger.ErrorContext(opCtx, "tray action failed", slog.String("action", name), slog.Any("err", err))
		}
	}()
}

// formatTraySpeed 将实时下行与上行字节速率格式化为紧凑的菜单栏文本（如 ↓1.2M ↑300K）。
func formatTraySpeed(downloadRate, uploadRate int64) string {
	return fmt.Sprintf("↓%s ↑%s", formatCompactRate(downloadRate), formatCompactRate(uploadRate))
}

func formatCompactRate(bytesPerSec int64) string {
	if bytesPerSec <= 0 {
		return "0B"
	}
	const (
		kb = 1024.0
		mb = 1024.0 * 1024.0
		gb = 1024.0 * 1024.0 * 1024.0
	)
	v := float64(bytesPerSec)
	switch {
	case v >= gb:
		return fmt.Sprintf("%.1fG", v/gb)
	case v >= mb:
		if v >= 10*mb {
			return fmt.Sprintf("%.0fM", v/mb)
		}
		return fmt.Sprintf("%.1fM", v/mb)
	case v >= kb:
		return fmt.Sprintf("%.0fK", v/kb)
	default:
		return fmt.Sprintf("%dB", bytesPerSec)
	}
}

func formatTraySpeedToolTip(speed string) string {
	return "Kite · " + speed
}

func formatStatusWithSpeed(baseStatus, speed string) string {
	if speed == "" {
		return baseStatus
	}
	if baseStatus == "" {
		return speed
	}
	return fmt.Sprintf("%s · %s", baseStatus, speed)
}

func formatTrayTitle(core app.CoreStatus) string {
	if !core.Running {
		return "Kite"
	}
	if core.TUNEnabled {
		return "Kite · TUN"
	}
	return "Kite · ON"
}

func formatStatusHeader(core app.CoreStatus) string {
	if !core.HelperRunning {
		return "Status: Helper Offline"
	}
	if !core.Running {
		return "Status: Core Stopped"
	}
	mode := cmp.Or(strings.TrimSpace(core.Mode), modeRule)
	modeLabel := strings.ToUpper(mode[:1]) + mode[1:]
	if core.TUNEnabled {
		return fmt.Sprintf("Status: Running · TUN · %s", modeLabel)
	}
	return fmt.Sprintf("Status: Running · %s", modeLabel)
}
