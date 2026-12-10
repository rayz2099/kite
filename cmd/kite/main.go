package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/fsnotify/fsnotify"

	"github.com/rayz2099/kite/frontend"
	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/internal/cli"
	"github.com/rayz2099/kite/internal/desktop"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

const (
	appName      = "Kite"
	windowWidth  = 1040
	windowHeight = 720
	minWidth     = 820
	minHeight    = 560
)

var appVersion = "0.0.11-alpha.2"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "kite: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// 带有任意子命令或 --help/--version 时直接走无头 CLI，避免抢占桌面单实例锁或初始化 WebView。
	if cli.ShouldRunCLI(args) {
		return cli.Execute(args, cli.Options{Version: appVersion})
	}

	fs := flag.NewFlagSet("kite", flag.ContinueOnError)
	socketAddr := fs.String("socket", ipc.DefaultEndpoint, "local IPC endpoint of kite-helper")
	dataDir := fs.String("data-dir", "", "directory for profiles and subscriptions")
	helperBin := fs.String("helper-bin", "", "explicit path to kite-helper binary")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	// 必须先设置应用名称再请求单实例锁（锁路径按 App Name + Bundle ID 派生），
	// 避免多开产生重复托盘图标、并发写 state.json 与自动更新检查竞争。
	mygo.App.SetName(appName)
	mygo.App.SetVersion(appVersion)
	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}

	resolvedDir, err := resolveDataDir(*dataDir)
	if err != nil {
		return err
	}
	store, err := profile.NewStore(resolvedDir)
	if err != nil {
		return fmt.Errorf("init profile store: %w", err)
	}
	initialState, err := store.State()
	if err != nil {
		return fmt.Errorf("read initial state: %w", err)
	}

	guiLogPath, err := logging.DefaultGUILogPath()
	if err != nil {
		return fmt.Errorf("resolve gui log path: %w", err)
	}
	helperLogPath, err := logging.DefaultHelperLogPath()
	if err != nil {
		return fmt.Errorf("resolve helper log path: %w", err)
	}
	logCfg := logging.Config{
		FilePath: guiLogPath,
		Level:    initialState.LogLevel,
		Format:   logging.FormatText,
	}
	logMgr, err := logging.New(logCfg)
	if err != nil {
		return fmt.Errorf("init gui logger: %w", err)
	}
	defer func() {
		_ = logMgr.Close()
	}()
	logger := logMgr.Slog()

	ipcClient := ipc.NewClient(*socketAddr)
	defer ipcClient.CloseIdleConnections()

	var quitting atomic.Bool
	quitUI := func() {
		quitting.Store(true)
		mygo.App.Quit()
	}

	var mainWin *mygo.Window
	desktopRT := desktopRuntime{
		parentWindow: func() *mygo.Window {
			if mainWin != nil && !mainWin.IsDestroyed() {
				return mainWin
			}
			return mygo.FocusedWindow()
		},
		quit: quitUI,
	}

	fetcher := subscription.NewFetcher(nil)
	svcCfg := app.Config{
		IPCClient:     ipcClient,
		Store:         store,
		Fetcher:       fetcher,
		Logger:        logger,
		Version:       appVersion,
		HelperBinary:  *helperBin,
		LogDir:        filepath.Dir(guiLogPath),
		GUILogPath:    guiLogPath,
		HelperLogPath: helperLogPath,
		SetLogLevel:   logMgr.SetLevel,
		Desktop:       desktopRT,
	}
	svc, err := app.NewKiteService(svcCfg)
	if err != nil {
		return fmt.Errorf("init kite service: %w", err)
	}

	distFS, err := frontend.Dist()
	if err != nil {
		return err
	}
	mygo.SetFrontend(distFS)
	mygo.BindAs("KiteService", svc)

	// 在启动主事件循环前应用持久化主题，避免首屏窗口出现明暗闪烁。
	mygo.Theme.SetSource(desktop.ToThemeSource(initialState.Theme))

	appCtx, cancelApp := context.WithCancel(context.Background())
	defer cancelApp()

	var bgWG sync.WaitGroup
	var trayCtrl *desktop.TrayController

	showMainWindow := func() {
		if mainWin == nil || mainWin.IsDestroyed() {
			return
		}
		mainWin.Show()
		mainWin.Focus()
		mygo.App.Focus()
	}

	mygo.App.WhenReady(func() {
		winOpts := buildMainWindowOptions()
		mainWin = mygo.NewWindow(winOpts)
		mainWin.OnClose(func(e *mygo.CloseEvent) {
			if !quitting.Load() {
				// 关闭主窗口时仅隐藏界面，保持特权 Helper 与 Core 后台运行不断网。
				e.PreventDefault()
				mainWin.Hide()
			}
		})

		ctrl, trayErr := desktop.NewTrayController(appCtx, svc, logger, showMainWindow, quitUI)
		if trayErr != nil {
			logger.Error("init system tray", slog.Any("err", trayErr))
			return
		}
		trayCtrl = ctrl
		app.RegisterStateHook(svc, ctrl.RefreshAsync)

		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			watchCLIReloads(appCtx, resolvedDir, svc, logger)
		}()

		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			svc.StartUpdateScheduler(appCtx)
		}()

		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			svc.StartRuleSetScheduler(appCtx)
		}()

		svc.StartAgentHTTPAuto(appCtx)

		if initialState.AutoStartProxy && initialState.ActiveProfileID != "" {
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				startCtx, cancel := context.WithTimeout(appCtx, 10*time.Second)
				defer cancel()
				state, stateErr := svc.GetState(startCtx)
				if stateErr != nil || !state.Core.HelperRunning || state.Core.Running {
					return
				}
				if _, startErr := svc.StartCore(startCtx); startErr != nil {
					logger.ErrorContext(startCtx, "auto start proxy on launch", slog.Any("err", startErr))
				}
			}()
		}
	})

	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows {
			showMainWindow()
		}
	})

	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		showMainWindow()
	})

	mygo.App.OnBeforeQuit(func(_ *mygo.QuitEvent) {
		quitting.Store(true)
	})

	mygo.App.OnQuit(func() {
		cancelApp()
		bgWG.Wait()
		_ = svc.Close(context.Background())
		if trayCtrl != nil {
			trayCtrl.Close()
		}
	})

	if err := mygo.App.Run(); err != nil {
		return fmt.Errorf("run desktop app: %w", err)
	}
	return nil
}

// buildMainWindowOptions 按宿主平台配置主窗口材质与透明策略，避免无系统毛玻璃的 Linux 桌面出现整窗透视。
func buildMainWindowOptions() mygo.WindowOptions {
	opts := mygo.WindowOptions{
		Title:          appName,
		URL:            "/",
		Width:          windowWidth,
		Height:         windowHeight,
		MinWidth:       minWidth,
		MinHeight:      minHeight,
		StateKey:       "main",
		TitleBarStyle:  mygo.TitleBarHiddenInset,
		TitleBarHeight: 48,
	}
	switch runtime.GOOS {
	case "darwin":
		opts.Vibrancy = mygo.VibrancyGlass
		opts.Transparent = true
		opts.TrafficLightPosition = &mygo.Point{X: 16, Y: 18}
	case "windows":
		// Windows 11 下 DWM Mica 材质比 Acrylic+Transparent 更稳定，可避免 WebView2 重绘闪烁。
		opts.Vibrancy = mygo.VibrancyMica
		opts.Transparent = false
	default:
		// Linux WebKitGTK 无系统毛玻璃材质，关闭透明并指定明暗底色，避免透视桌面与首屏闪烁。
		opts.Vibrancy = mygo.VibrancyNone
		opts.Transparent = false
		opts.BackgroundColor = "light-dark(#f2f4f8, #16181d)"
	}
	return opts
}

func resolveDataDir(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "kite"), nil
}

// desktopRuntime 将桌面宿主能力绑定到真实 mygo 窗口与原生对话框，使文件选择框以原生 Sheet 形式挂载到主窗口。
type desktopRuntime struct {
	parentWindow func() *mygo.Window
	quit         func()
}

var _ app.DesktopRuntime = desktopRuntime{}

func (desktopRuntime) OpenAtLogin() bool {
	return mygo.App.OpenAtLogin()
}

func (desktopRuntime) SetOpenAtLogin(open bool) error {
	return mygo.App.SetOpenAtLogin(open)
}

func (desktopRuntime) SetThemeSource(theme string) {
	mygo.Theme.SetSource(desktop.ToThemeSource(theme))
}

// watchCLIReloads 监听数据目录下的 .gui-reload 触发文件，使 CLI 修改配置后运行中的桌面端与托盘能即时同步刷新。
func watchCLIReloads(ctx context.Context, dataDir string, svc *app.KiteService, logger *slog.Logger) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		logger.Warn("init cli reload watcher", slog.Any("err", err))
		return
	}
	defer func() {
		_ = watcher.Close()
	}()

	if err := watcher.Add(dataDir); err != nil {
		logger.Warn("watch data dir for cli reload", slog.String("dir", dataDir), slog.Any("err", err))
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-watcher.Events:
			if !ok {
				return
			}
			if filepath.Base(ev.Name) == cli.ReloadTriggerFile && ev.Has(fsnotify.Write|fsnotify.Create) {
				svc.NotifyExternalChange()
			}
		case watchErr, ok := <-watcher.Errors:
			if !ok {
				return
			}
			logger.Warn("cli reload watcher error", slog.Any("err", watchErr))
		}
	}
}

func (desktopRuntime) OpenDir(ctx context.Context, dir string) error {
	return logging.OpenDir(ctx, dir)
}

func (d desktopRuntime) PickSubscriptionFile(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("pick subscription file: %w", err)
	}
	var parent *mygo.Window
	if d.parentWindow != nil {
		parent = d.parentWindow()
	}
	opts := mygo.OpenDialogOptions{
		Parent: parent,
		Title:  "Select Subscription File",
		Filters: []mygo.FileFilter{
			{
				Name:       "Subscription Files",
				Extensions: []string{"json", "yaml", "yml", "txt", "conf"},
			},
		},
	}
	paths, err := mygo.Dialog.Open(opts)
	if err != nil {
		return "", fmt.Errorf("open subscription file dialog: %w", err)
	}
	if len(paths) == 0 {
		return "", nil
	}
	return paths[0], nil
}

// SaveFile 调起系统原生保存文件对话框，默认定位到用户 Downloads（若存在）或 Home 目录。
func (d desktopRuntime) SaveFile(ctx context.Context, title, defaultName, filterName string, extensions []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("save file dialog: %w", err)
	}
	var parent *mygo.Window
	if d.parentWindow != nil {
		parent = d.parentWindow()
	}
	defaultPath := defaultName
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		downloads := filepath.Join(home, "Downloads")
		if info, statErr := os.Stat(downloads); statErr == nil && info.IsDir() {
			defaultPath = filepath.Join(downloads, defaultName)
		} else {
			defaultPath = filepath.Join(home, defaultName)
		}
	}
	opts := mygo.SaveDialogOptions{
		Parent:            parent,
		Title:             title,
		DefaultPath:       defaultPath,
		CreateDirectories: true,
	}
	if len(extensions) > 0 {
		opts.Filters = []mygo.FileFilter{{Name: filterName, Extensions: extensions}}
	}
	path, err := mygo.Dialog.Save(opts)
	if err != nil {
		return "", fmt.Errorf("save file dialog: %w", err)
	}
	return path, nil
}

func (d desktopRuntime) Quit() {
	if d.quit != nil {
		d.quit()
		return
	}
	mygo.App.Quit()
}
