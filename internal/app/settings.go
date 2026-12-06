package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/egoist/mygo"

	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/profile"
)

const (
	logSourceGUI    = "gui"
	logSourceHelper = "helper"
)

// ErrInvalidLogSource 表示查询最近日志时传入了非法的日志来源（仅支持 gui / helper）。
var ErrInvalidLogSource = errors.New("app: invalid log source")

// DesktopRuntime 抽象桌面宿主环境能力（开机自启、主题切换、打开日志目录、文件选择框与退出应用），便于测试隔离真实 .app Bundle。
type DesktopRuntime interface {
	OpenAtLogin() bool
	SetOpenAtLogin(open bool) error
	SetThemeSource(theme string)
	OpenDir(ctx context.Context, dir string) error
	PickSubscriptionFile(ctx context.Context) (string, error)
	Quit()
}

type mygoDesktopRuntime struct{}

var _ DesktopRuntime = mygoDesktopRuntime{}

func (mygoDesktopRuntime) OpenAtLogin() bool {
	return mygo.App.OpenAtLogin()
}

func (mygoDesktopRuntime) SetOpenAtLogin(open bool) error {
	return mygo.App.SetOpenAtLogin(open)
}

func (mygoDesktopRuntime) SetThemeSource(theme string) {
	mygo.Theme.SetSource(ToThemeSource(theme))
}

func (mygoDesktopRuntime) OpenDir(ctx context.Context, dir string) error {
	return logging.OpenDir(ctx, dir)
}

func (mygoDesktopRuntime) PickSubscriptionFile(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("pick subscription file: %w", err)
	}
	opts := mygo.OpenDialogOptions{
		Parent: mygo.FocusedWindow(),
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

func (mygoDesktopRuntime) Quit() {
	mygo.App.Quit()
}

// ToThemeSource 将持久化主题字符串映射为 mygo 原生主题枚举。
func ToThemeSource(theme string) mygo.ThemeSource {
	switch strings.ToLower(strings.TrimSpace(theme)) {
	case "light":
		return mygo.ThemeLight
	case "dark":
		return mygo.ThemeDark
	default:
		return mygo.ThemeSystem
	}
}

// GetSettings 读取客户端全部持久化设置、系统登录项状态与日志路径信息。
func (s *KiteService) GetSettings(_ context.Context) (Settings, error) {
	st, err := s.store.State()
	if err != nil {
		return Settings{}, fmt.Errorf("read profile state: %w", err)
	}

	return Settings{
		Theme:              st.Theme,
		Language:           st.Language,
		LaunchAtLogin:      s.desktop.OpenAtLogin(),
		AutoStartProxy:     st.AutoStartProxy,
		ShowTraySpeed:      st.ShowTraySpeedEnabled(),
		TUNEnabled:         st.TUNEnabled,
		SystemProxyEnabled: st.SystemProxyEnabled,
		AllowLAN:           st.AllowLAN,
		MixedPort:          st.MixedPort,
		Mode:               st.Mode,
		LogLevel:           st.LogLevel,
		LogDir:              s.logDir,
		HelperLogPath:       s.helperLogPath,
		Version:             s.version,
		AutoCheckUpdate:     st.AutoCheckUpdateEnabled(),
		UpdateIntervalHours: st.UpdateIntervalHours,
	}, nil
}

// UpdateSettings 校验并持久化客户端设置，按需应用主题、开机自启与日志级别，并在代理参数变更且 Core 运行中时热重载 Core。
func (s *KiteService) UpdateSettings(ctx context.Context, req UpdateSettingsRequest) (Settings, error) {
	current, err := s.store.State()
	if err != nil {
		return Settings{}, fmt.Errorf("read profile state: %w", err)
	}

	next := current
	if req.Theme != nil {
		next.Theme = *req.Theme
	}
	if req.Language != nil {
		next.Language = *req.Language
	}
	if req.AutoStartProxy != nil {
		next.AutoStartProxy = *req.AutoStartProxy
	}
	if req.ShowTraySpeed != nil {
		showSpeed := *req.ShowTraySpeed
		next.ShowTraySpeed = &showSpeed
	}
	if req.TUNEnabled != nil {
		next.TUNEnabled = *req.TUNEnabled
	}
	if req.SystemProxyEnabled != nil {
		next.SystemProxyEnabled = *req.SystemProxyEnabled
	}
	if req.AllowLAN != nil {
		next.AllowLAN = *req.AllowLAN
	}
	if req.MixedPort != nil {
		next.MixedPort = *req.MixedPort
	}
	if req.Mode != nil {
		next.Mode = *req.Mode
	}
	if req.LogLevel != nil {
		next.LogLevel = *req.LogLevel
	}
	if req.AutoCheckUpdate != nil {
		autoCheck := *req.AutoCheckUpdate
		next.AutoCheckUpdate = &autoCheck
	}
	if req.UpdateIntervalHours != nil {
		next.UpdateIntervalHours = *req.UpdateIntervalHours
	}

	normalized, err := profile.NormalizeState(next)
	if err != nil {
		return Settings{}, fmt.Errorf("validate settings: %w", err)
	}

	proxyChanged := normalized.TUNEnabled != current.TUNEnabled ||
		normalized.SystemProxyEnabled != current.SystemProxyEnabled ||
		normalized.AllowLAN != current.AllowLAN ||
		normalized.MixedPort != current.MixedPort
	sysProxyChanged := normalized.SystemProxyEnabled != current.SystemProxyEnabled ||
		(normalized.SystemProxyEnabled && normalized.MixedPort != current.MixedPort)
	modeChanged := normalized.Mode != current.Mode
	themeChanged := normalized.Theme != current.Theme
	logLevelChanged := normalized.LogLevel != current.LogLevel

	if err := s.applyRuntimeSettingsIfRunning(ctx, normalized, proxyChanged, modeChanged, sysProxyChanged); err != nil {
		return Settings{}, err
	}

	if req.LaunchAtLogin != nil {
		if *req.LaunchAtLogin != s.desktop.OpenAtLogin() {
			if err := s.desktop.SetOpenAtLogin(*req.LaunchAtLogin); err != nil {
				return Settings{}, fmt.Errorf("update launch at login: %w", err)
			}
		}
	}

	if err := s.store.SaveState(normalized); err != nil {
		return Settings{}, fmt.Errorf("save settings state: %w", err)
	}

	if themeChanged {
		s.desktop.SetThemeSource(normalized.Theme)
	}
	if logLevelChanged && s.setLogLevel != nil {
		if err := s.setLogLevel(normalized.LogLevel); err != nil {
			return Settings{}, fmt.Errorf("apply log level: %w", err)
		}
	}

	s.notifyStateChanged()
	return s.GetSettings(ctx)
}

// SetSystemProxyEnabled 切换本地系统代理开关；若 Core 正在运行且存在激活配置，经 Helper 校验后热重载生效。
func (s *KiteService) SetSystemProxyEnabled(ctx context.Context, enabled bool) (CoreStatus, error) {
	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}

	next := st
	next.SystemProxyEnabled = enabled

	if err := s.applyRuntimeSettingsIfRunning(ctx, next, true, false, true); err != nil {
		return CoreStatus{}, err
	}

	if err := s.store.SaveState(next); err != nil {
		return CoreStatus{}, fmt.Errorf("save system proxy state: %w", err)
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// UninstallHelper 触发系统级特权 Helper 卸载流程，并刷新当前运行态。
func (s *KiteService) UninstallHelper(ctx context.Context) error {
	if err := s.uninstallFn(ctx); err != nil {
		s.logger.ErrorContext(ctx, "uninstall helper failed", slog.Any("err", err))
		return fmt.Errorf("uninstall helper: %w", err)
	}

	s.notifyStateChanged()
	return nil
}

// RecentLogs 读取 GUI 或 Helper 日志文件的末尾若干行，便于设置页排查运行问题。
func (s *KiteService) RecentLogs(_ context.Context, source string, limit int) ([]string, error) {
	normalized := strings.ToLower(strings.TrimSpace(source))
	var path string
	switch normalized {
	case logSourceGUI:
		path = s.guiLogPath
	case logSourceHelper:
		path = s.helperLogPath
	default:
		return nil, fmt.Errorf("recent logs source %q: %w", source, ErrInvalidLogSource)
	}

	lines, err := logging.ReadRecent(path, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s logs: %w", normalized, err)
	}
	return lines, nil
}

// OpenLogDir 使用系统文件管理器打开 GUI 日志目录。
func (s *KiteService) OpenLogDir(ctx context.Context) error {
	if err := s.desktop.OpenDir(ctx, s.logDir); err != nil {
		return fmt.Errorf("open log dir: %w", err)
	}
	return nil
}

// PickSubscriptionFile 打开原生文件选择对话框，供前端选取本地订阅或原生 sing-box 配置文件。
func (s *KiteService) PickSubscriptionFile(ctx context.Context) (string, error) {
	path, err := s.desktop.PickSubscriptionFile(ctx)
	if err != nil {
		return "", fmt.Errorf("pick subscription file: %w", err)
	}
	return path, nil
}

func (s *KiteService) applyRuntimeSettingsIfRunning(
	ctx context.Context,
	st profile.State,
	proxyChanged bool,
	modeChanged bool,
	sysProxyChanged bool,
) error {
	if !proxyChanged && !modeChanged && !sysProxyChanged {
		return nil
	}

	helperStatus, statusErr := s.ipc.Status(ctx)
	if statusErr != nil || !helperStatus.Running {
		if sysProxyChanged && !st.SystemProxyEnabled {
			return s.syncSystemProxy(ctx, false, st.MixedPort)
		}
		return nil
	}

	if proxyChanged && st.ActiveProfileID != "" {
		canonicalBytes, err := s.store.ReadApplied(st.ActiveProfileID)
		if err != nil {
			return fmt.Errorf("read applied profile: %w", err)
		}
		runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, st)
		if err != nil {
			return err
		}
		if err := s.validateWithHelper(ctx, runtimeConfig); err != nil {
			return fmt.Errorf("validate updated profile: %w", err)
		}
		req := ipcReloadRequest(st.ActiveProfileID, runtimeConfig)
		if err := s.ipc.ReloadCore(ctx, req); err != nil {
			return fmt.Errorf("reload core: %w", err)
		}
		if err := s.syncModeToHelper(ctx, st.Mode); err != nil {
			return err
		}
		if sysProxyChanged {
			return s.syncSystemProxy(ctx, st.SystemProxyEnabled, st.MixedPort)
		}
		return nil
	}

	if sysProxyChanged {
		if err := s.syncSystemProxy(ctx, st.SystemProxyEnabled, st.MixedPort); err != nil {
			return err
		}
	}

	if modeChanged {
		return s.syncModeToHelper(ctx, st.Mode)
	}
	return nil
}
