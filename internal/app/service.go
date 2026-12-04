package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rayz2099/kite/internal/helper"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

const (
	// DefaultVersion 为 Kite 桌面端与内置服务的默认版本号。
	DefaultVersion = "0.0.1"

	modeRule   = "rule"
	modeGlobal = "global"
	modeDirect = "direct"
)

var (
	// ErrInvalidConfig 表示初始化 KiteService 缺少必需的依赖组件。
	ErrInvalidConfig = errors.New("app: invalid service config")
	// ErrNoActiveProfile 表示当前尚未应用任何 Profile，无法直接启动 Core。
	ErrNoActiveProfile = errors.New("app: no active profile applied")
	// ErrInvalidMode 表示目标 Outbound Mode 不在 rule/global/direct 合法范围内。
	ErrInvalidMode = errors.New("app: invalid outbound mode")
	// ErrHelperBinaryNotFound 表示未能定位内置资源目录或可执行文件同目录下的 kite-helper 二进制。
	ErrHelperBinaryNotFound = errors.New("app: kite-helper binary not found")
)

// Config 定义 KiteService 所需的显式依赖，便于生产注入与测试隔离。
type Config struct {
	IPCClient     *ipc.Client
	Store         *profile.Store
	Fetcher       *subscription.Fetcher
	Logger        *slog.Logger
	Platform      string
	Version       string
	HelperBinary  string
	LogDir        string
	GUILogPath    string
	HelperLogPath string
	SetLogLevel   func(level string) error
	Desktop       DesktopRuntime
	InstallFn     func(ctx context.Context, binaryPath string) error
	UninstallFn   func(ctx context.Context) error
	IsInstalled   func() bool
	UpdateAPIURL  string
	OpenURLFn     func(ctx context.Context, rawURL string) error
	OnStateChange func()
}

// KiteService 是暴露给 mygo WebView 与原生托盘的 GUI 应用服务，负责编排订阅、Profile 与 Helper IPC。
type KiteService struct {
	ipc           *ipc.Client
	store         *profile.Store
	fetcher       *subscription.Fetcher
	logger        *slog.Logger
	platform      string
	version       string
	helperBinary  string
	logDir        string
	guiLogPath    string
	helperLogPath string
	setLogLevel   func(level string) error
	desktop       DesktopRuntime
	installFn     func(ctx context.Context, binaryPath string) error
	uninstallFn   func(ctx context.Context) error
	isInstalled   func() bool
	updateAPIURL  string
	openURLFn     func(ctx context.Context, rawURL string) error

	hookMu        sync.RWMutex
	onStateChange func()
}

// NewKiteService 构造 GUI 应用服务，强制校验 IPC 客户端与 Profile 存储非空。
func NewKiteService(cfg Config) (*KiteService, error) {
	if cfg.IPCClient == nil || cfg.Store == nil {
		return nil, ErrInvalidConfig
	}

	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = subscription.NewFetcher(nil)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	platform := cmp.Or(strings.TrimSpace(cfg.Platform), runtime.GOOS)
	version := cmp.Or(strings.TrimSpace(cfg.Version), DefaultVersion)
	desktop := cfg.Desktop
	if desktop == nil {
		desktop = mygoDesktopRuntime{}
	}
	installFn := cfg.InstallFn
	if installFn == nil {
		installFn = helper.Install
	}
	uninstallFn := cfg.UninstallFn
	if uninstallFn == nil {
		uninstallFn = helper.Uninstall
	}
	isInstalled := cfg.IsInstalled
	if isInstalled == nil {
		isInstalled = helper.IsInstalled
	}
	updateAPIURL := cmp.Or(strings.TrimSpace(cfg.UpdateAPIURL), githubReleasesAPIURL)
	openURLFn := cfg.OpenURLFn
	if openURLFn == nil {
		openURLFn = openBrowserURL
	}

	guiLogPath := strings.TrimSpace(cfg.GUILogPath)
	if guiLogPath == "" {
		if resolved, err := logging.DefaultGUILogPath(); err == nil {
			guiLogPath = resolved
		}
	}
	helperLogPath := strings.TrimSpace(cfg.HelperLogPath)
	if helperLogPath == "" {
		if resolved, err := logging.DefaultHelperLogPath(); err == nil {
			helperLogPath = resolved
		}
	}
	logDir := strings.TrimSpace(cfg.LogDir)
	if logDir == "" && guiLogPath != "" {
		logDir = filepath.Dir(guiLogPath)
	}

	return &KiteService{
		ipc:           cfg.IPCClient,
		store:         cfg.Store,
		fetcher:       fetcher,
		logger:        logger,
		platform:      platform,
		version:       version,
		helperBinary:  strings.TrimSpace(cfg.HelperBinary),
		logDir:        logDir,
		guiLogPath:    guiLogPath,
		helperLogPath: helperLogPath,
		setLogLevel:   cfg.SetLogLevel,
		desktop:       desktop,
		installFn:     installFn,
		uninstallFn:   uninstallFn,
		isInstalled:   isInstalled,
		updateAPIURL:  updateAPIURL,
		openURLFn:     openURLFn,
		onStateChange: cfg.OnStateChange,
	}, nil
}

// RegisterStateHook 为指定 KiteService 注册状态变更回调，避免在绑定服务上暴露非 JSON 可序列化的导出方法。
func RegisterStateHook(svc *KiteService, fn func()) {
	if svc == nil {
		return
	}
	svc.hookMu.Lock()
	svc.onStateChange = fn
	svc.hookMu.Unlock()
}

// GetState 聚合 Helper 运行态、策略组列表与订阅列表，即使 Helper 未运行也能安全返回本地视图。
func (s *KiteService) GetState(ctx context.Context) (AppState, error) {
	subs, st, err := s.loadSubscriptionsWithState()
	if err != nil {
		return AppState{}, err
	}

	coreStatus := s.buildCoreStatus(ctx, st, subs)
	groups := make([]PolicyGroup, 0)
	if coreStatus.Running {
		fetchedGroups, groupErr := s.fetchPolicyGroups(ctx)
		if groupErr == nil {
			groups = fetchedGroups
		}
	}

	return AppState{
		Version:            s.version,
		SystemProxyEnabled: st.SystemProxyEnabled,
		Core:               coreStatus,
		Groups:             groups,
		Subscriptions:      subs,
	}, nil
}

// StartCore 使用当前已生效的 Applied Profile 启动 Core，并同步恢复持久化的 Outbound Mode。
func (s *KiteService) StartCore(ctx context.Context) (CoreStatus, error) {
	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}
	if st.ActiveProfileID == "" {
		return CoreStatus{}, ErrNoActiveProfile
	}

	canonicalBytes, err := s.store.ReadApplied(st.ActiveProfileID)
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read applied profile: %w", err)
	}

	runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, st)
	if err != nil {
		return CoreStatus{}, err
	}

	req := ipc.StartRequest{
		ProfileID:  st.ActiveProfileID,
		ConfigJSON: runtimeConfig,
	}
	if err := s.ipc.StartCore(ctx, req); err != nil {
		return CoreStatus{}, fmt.Errorf("start core: %w", err)
	}

	if err := s.syncModeToHelper(ctx, st.Mode); err != nil {
		return CoreStatus{}, err
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// StopCore 请求特权 Helper 停止运行中的 Core。
func (s *KiteService) StopCore(ctx context.Context) (CoreStatus, error) {
	if err := s.ipc.StopCore(ctx); err != nil {
		return CoreStatus{}, fmt.Errorf("stop core: %w", err)
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// SetTUNEnabled 切换 TUN 虚拟网卡开关；若有激活 Profile，会基于完整 canonical Applied 派生运行时配置并经 Helper 校验后热重载或启动 Core。
func (s *KiteService) SetTUNEnabled(ctx context.Context, enabled bool) (CoreStatus, error) {
	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}

	if st.ActiveProfileID == "" {
		st.TUNEnabled = enabled
		if err := s.store.SaveState(st); err != nil {
			return CoreStatus{}, fmt.Errorf("save tun state: %w", err)
		}
		s.notifyStateChanged()
		return s.currentCoreStatus(ctx)
	}

	canonicalBytes, err := s.store.ReadApplied(st.ActiveProfileID)
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read applied profile: %w", err)
	}

	// 不覆盖 applied/<id>.json，确保关闭再开启 TUN 时保留原始 tun-in 及关联路由规则。
	nextState := st
	nextState.TUNEnabled = enabled
	runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, nextState)
	if err != nil {
		return CoreStatus{}, fmt.Errorf("resynthesize profile for tun: %w", err)
	}

	if err := s.validateWithHelper(ctx, runtimeConfig); err != nil {
		return CoreStatus{}, fmt.Errorf("validate tun profile: %w", err)
	}

	if err := s.store.SaveState(nextState); err != nil {
		return CoreStatus{}, fmt.Errorf("save tun state: %w", err)
	}

	if err := s.reloadOrStartCore(ctx, nextState.ActiveProfileID, runtimeConfig, nextState.Mode); err != nil {
		return CoreStatus{}, err
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// SetMode 校验并持久化全局 Outbound Mode，若 Core 正在运行则同步下发至 Helper。
func (s *KiteService) SetMode(ctx context.Context, mode string) (CoreStatus, error) {
	normalized, err := normalizeMode(mode)
	if err != nil {
		return CoreStatus{}, err
	}

	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}
	st.Mode = normalized
	if err := s.store.SaveState(st); err != nil {
		return CoreStatus{}, fmt.Errorf("save mode state: %w", err)
	}

	helperStatus, statusErr := s.ipc.Status(ctx)
	if statusErr == nil && helperStatus.Running {
		req := ipc.ModeRequest{Mode: normalized}
		if err := s.ipc.SetMode(ctx, req); err != nil {
			return CoreStatus{}, fmt.Errorf("apply mode to helper: %w", err)
		}
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// PolicyGroups 查询当前运行中 Core 的策略组列表；Core 未运行时返回空列表。
func (s *KiteService) PolicyGroups(ctx context.Context) ([]PolicyGroup, error) {
	status, err := s.ipc.Status(ctx)
	if err != nil || !status.Running {
		return []PolicyGroup{}, nil
	}
	return s.fetchPolicyGroups(ctx)
}

// Activity 查询当前 Core 的实时流量速率、活跃连接与聚合排行；Helper 离线或 Core 未运行时返回零值快照。
func (s *KiteService) Activity(ctx context.Context) (ActivitySnapshot, error) {
	raw, err := s.ipc.Activity(ctx)
	if err != nil {
		return emptyAppActivitySnapshot(), nil
	}
	return mapIPCActivity(raw), nil
}

// SelectOutbound 将指定 Policy Group 切换至目标 Outbound，并刷新托盘选中态。
func (s *KiteService) SelectOutbound(ctx context.Context, group, outbound string) error {
	req := ipc.SelectRequest{
		Group:    group,
		Outbound: outbound,
	}
	if err := s.ipc.SelectOutbound(ctx, req); err != nil {
		return fmt.Errorf("select outbound: %w", err)
	}

	s.notifyStateChanged()
	return nil
}

// URLTestGroup 对目标 Policy Group 内所有节点执行延迟测速，返回节点到毫秒延迟的映射。
func (s *KiteService) URLTestGroup(ctx context.Context, group string) (map[string]uint16, error) {
	req := ipc.URLTestRequest{Group: group}
	resp, err := s.ipc.URLTest(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("url test group: %w", err)
	}

	s.notifyStateChanged()
	if resp.Delays == nil {
		return map[string]uint16{}, nil
	}
	return resp.Delays, nil
}

// URLTestOutbound 对单个 Outbound 执行延迟测速，返回毫秒延迟。
func (s *KiteService) URLTestOutbound(ctx context.Context, outbound string) (uint16, error) {
	req := ipc.URLTestRequest{Outbound: outbound}
	resp, err := s.ipc.URLTest(ctx, req)
	if err != nil {
		return 0, fmt.Errorf("url test outbound: %w", err)
	}

	s.notifyStateChanged()
	delay, ok := resp.Delays[outbound]
	if !ok {
		return 0, fmt.Errorf("url test outbound %q: no delay reported", outbound)
	}
	return delay, nil
}

// ListSubscriptions 列出全部订阅源及其 Draft/Applied 状态。
func (s *KiteService) ListSubscriptions(_ context.Context) ([]SubscriptionItem, error) {
	items, _, err := s.loadSubscriptionsWithState()
	if err != nil {
		return nil, err
	}
	return items, nil
}

// AddSubscription 新增订阅源并立即按指定直连或代理模式拉取转换写入 Draft，全程不中断运行中的 Core。
func (s *KiteService) AddSubscription(ctx context.Context, name, rawURL, format string, useProxy bool) (SubscriptionItem, error) {
	parsedFormat, err := parseSubscriptionFormat(format)
	if err != nil {
		return SubscriptionItem{}, err
	}

	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}

	trimmedName := strings.TrimSpace(name)
	trimmedURL := strings.TrimSpace(rawURL)
	proxyURL := s.proxyURLForMode(st, useProxy)

	rawPayload, err := s.fetcher.FetchWithProxy(ctx, trimmedURL, proxyURL)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("fetch subscription: %w", err)
	}

	parsed, err := subscription.Parse(trimmedName, parsedFormat, rawPayload)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("parse subscription: %w", err)
	}

	// Draft 与 Applied 始终持久化包含完整 tun-in 的 canonical 配置，运行时再按 TUN 开关派生。
	configJSON, err := s.synthesizeParsed(parsed, true)
	if err != nil {
		return SubscriptionItem{}, err
	}

	now := time.Now().UTC()
	sub := profile.Subscription{
		Name:      trimmedName,
		URL:       trimmedURL,
		Format:    string(parsed.Format),
		UseProxy:  useProxy,
		NodeCount: countParsedNodes(parsed),
		UpdatedAt: now,
	}
	saved, err := s.store.AddSubscription(sub)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("add subscription: %w", err)
	}

	if err := s.store.SaveDraft(saved.ID, configJSON); err != nil {
		_ = s.store.DeleteSubscription(saved.ID)
		return SubscriptionItem{}, fmt.Errorf("save initial draft: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(saved, st.ActiveProfileID), nil
}

// DeleteSubscription 删除订阅源及其关联的 Draft/Applied 配置。
func (s *KiteService) DeleteSubscription(_ context.Context, id string) error {
	if err := s.store.DeleteSubscription(id); err != nil {
		return fmt.Errorf("delete subscription: %w", err)
	}

	s.notifyStateChanged()
	return nil
}

// SetSubscriptionProxy 持久化切换指定订阅源的拉取模式（直连或走本地代理）。
func (s *KiteService) SetSubscriptionProxy(_ context.Context, id string, useProxy bool) (SubscriptionItem, error) {
	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}
	updated, err := s.store.SetSubscriptionProxy(id, useProxy)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("set subscription proxy: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// RefreshSubscription 按指定直连或代理模式重新拉取订阅并更新 Draft 草稿，同时持久化代理偏好，绝不中断当前运行中的 Core。
func (s *KiteService) RefreshSubscription(ctx context.Context, id string, useProxy bool) (SubscriptionItem, error) {
	sub, st, err := s.findSubscription(id)
	if err != nil {
		return SubscriptionItem{}, err
	}

	parsedFormat, err := parseSubscriptionFormat(sub.Format)
	if err != nil {
		return SubscriptionItem{}, err
	}

	if sub.UseProxy != useProxy {
		updatedSub, err := s.store.SetSubscriptionProxy(sub.ID, useProxy)
		if err != nil {
			return SubscriptionItem{}, fmt.Errorf("persist subscription proxy mode: %w", err)
		}
		sub = updatedSub
	}

	proxyURL := s.proxyURLForMode(st, useProxy)
	rawPayload, err := s.fetcher.FetchWithProxy(ctx, sub.URL, proxyURL)
	if err != nil {
		_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, err.Error())
		return SubscriptionItem{}, fmt.Errorf("fetch subscription: %w", err)
	}

	parsed, err := subscription.Parse(sub.Name, parsedFormat, rawPayload)
	if err != nil {
		_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, err.Error())
		return SubscriptionItem{}, fmt.Errorf("parse subscription: %w", err)
	}

	// 刷新 Draft 保持完整 canonical 配置，避免在 TUN 关闭状态下丢失原始 tun-in 定义。
	configJSON, err := s.synthesizeParsed(parsed, true)
	if err != nil {
		_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, err.Error())
		return SubscriptionItem{}, err
	}

	if err := s.store.SaveDraft(sub.ID, configJSON); err != nil {
		return SubscriptionItem{}, fmt.Errorf("save refreshed draft: %w", err)
	}

	now := time.Now().UTC()
	nodeCount := countParsedNodes(parsed)
	updated, err := s.store.UpdateSubscriptionMeta(sub.ID, nodeCount, now, "")
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("update subscription metadata: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// ApplySubscription 先经 Helper 校验 Draft 配置，再原子切换为 Applied 并重载或拉起 Core。
func (s *KiteService) ApplySubscription(ctx context.Context, id string) (CoreStatus, error) {
	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}

	if err := s.store.ApplyDraft(ctx, id, s.validateWithHelper); err != nil {
		return CoreStatus{}, fmt.Errorf("apply subscription: %w", err)
	}

	canonicalBytes, err := s.store.ReadApplied(id)
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read applied profile: %w", err)
	}

	runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, st)
	if err != nil {
		return CoreStatus{}, err
	}

	if err := s.reloadOrStartCore(ctx, id, runtimeConfig, st.Mode); err != nil {
		return CoreStatus{}, err
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// InstallHelper 定位打包资源或同目录的 kite-helper 可执行文件并触发系统级特权安装。
func (s *KiteService) InstallHelper(ctx context.Context) error {
	binPath, err := s.resolveHelperBinary()
	if err != nil {
		return err
	}
	if err := s.installFn(ctx, binPath); err != nil {
		return fmt.Errorf("install helper: %w", err)
	}

	s.notifyStateChanged()
	return nil
}

func (s *KiteService) validateWithHelper(ctx context.Context, configJSON []byte) error {
	req := ipc.ValidateRequest{ConfigJSON: configJSON}
	if err := s.ipc.ValidateCore(ctx, req); err != nil {
		return fmt.Errorf("helper validate: %w", err)
	}
	return nil
}

func (s *KiteService) reloadOrStartCore(ctx context.Context, profileID string, configJSON []byte, mode string) error {
	status, err := s.ipc.Status(ctx)
	if err != nil {
		return fmt.Errorf("query helper status: %w", err)
	}

	req := ipc.StartRequest{
		ProfileID:  profileID,
		ConfigJSON: configJSON,
	}
	if status.Running {
		if err := s.ipc.ReloadCore(ctx, req); err != nil {
			return fmt.Errorf("reload core: %w", err)
		}
	} else {
		if err := s.ipc.StartCore(ctx, req); err != nil {
			return fmt.Errorf("start core: %w", err)
		}
	}

	return s.syncModeToHelper(ctx, mode)
}

func (s *KiteService) syncModeToHelper(ctx context.Context, mode string) error {
	if mode == "" {
		return nil
	}
	normalized, err := normalizeMode(mode)
	if err != nil {
		return err
	}
	req := ipc.ModeRequest{Mode: normalized}
	if err := s.ipc.SetMode(ctx, req); err != nil {
		return fmt.Errorf("sync outbound mode: %w", err)
	}
	return nil
}

func (s *KiteService) synthesizeParsed(parsed *subscription.ParseResult, tunEnabled bool) ([]byte, error) {
	dataDir, err := s.ensureDataDir()
	if err != nil {
		return nil, err
	}
	opts := profile.SynthOptions{
		Platform:     s.platform,
		TUNEnabled:   tunEnabled,
		DataDir:      dataDir,
		Nodes:        parsed.Nodes,
		NativeConfig: parsed.NativeConfig,
	}
	data, err := profile.Synthesize(opts)
	if err != nil {
		return nil, fmt.Errorf("synthesize profile: %w", err)
	}
	return data, nil
}

// deriveRuntimeConfig 基于 canonical Applied 配置按当前本地设置（TUN、系统代理、端口、模式与数据目录）派生发往 Helper 的运行时配置。
func (s *KiteService) deriveRuntimeConfig(canonical []byte, st profile.State) ([]byte, error) {
	dataDir, err := s.ensureDataDir()
	if err != nil {
		return nil, err
	}
	opts := profile.SynthOptions{
		Platform:           s.platform,
		TUNEnabled:         st.TUNEnabled,
		SystemProxyEnabled: st.SystemProxyEnabled,
		MixedPort:          st.MixedPort,
		Mode:               st.Mode,
		DataDir:            dataDir,
		NativeConfig:       canonical,
	}
	data, err := profile.Synthesize(opts)
	if err != nil {
		return nil, fmt.Errorf("derive runtime config: %w", err)
	}
	return data, nil
}

// ensureDataDir 确保用户数据目录存在，避免重定向后的 cache.db 因父目录缺失而打开失败。
func (s *KiteService) ensureDataDir() (string, error) {
	dataDir := s.store.DataDir()
	if dataDir == "" {
		return "", nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", fmt.Errorf("ensure profile data dir %s: %w", dataDir, err)
	}
	return dataDir, nil
}

func ipcReloadRequest(profileID string, configJSON []byte) ipc.StartRequest {
	return ipc.StartRequest{
		ProfileID:  profileID,
		ConfigJSON: configJSON,
	}
}

func (s *KiteService) fetchPolicyGroups(ctx context.Context) ([]PolicyGroup, error) {
	rawGroups, err := s.ipc.Policies(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch policies: %w", err)
	}

	result := make([]PolicyGroup, 0, len(rawGroups))
	for _, g := range rawGroups {
		all := g.All
		if all == nil {
			all = []string{}
		}
		item := PolicyGroup{
			Tag:       g.Tag,
			Type:      g.Type,
			Now:       g.Now,
			All:       all,
			Latencies: g.Delays,
		}
		result = append(result, item)
	}
	return result, nil
}

func (s *KiteService) currentCoreStatus(ctx context.Context) (CoreStatus, error) {
	subs, st, err := s.loadSubscriptionsWithState()
	if err != nil {
		return CoreStatus{}, err
	}
	return s.buildCoreStatus(ctx, st, subs), nil
}

func (s *KiteService) buildCoreStatus(ctx context.Context, st profile.State, subs []SubscriptionItem) CoreStatus {
	installed := s.isInstalled()
	helperRunning := s.ipc.Ping(ctx) == nil

	out := CoreStatus{
		Running:            false,
		TUNEnabled:         st.TUNEnabled,
		SystemProxyEnabled: st.SystemProxyEnabled,
		Mode:               cmp.Or(st.Mode, modeRule),
		HelperInstalled:    installed,
		HelperRunning:      helperRunning,
		ActiveProfileID:    st.ActiveProfileID,
	}

	if helperRunning {
		ipcStatus, err := s.ipc.Status(ctx)
		if err == nil {
			out.Running = ipcStatus.Running
			out.LastError = ipcStatus.LastError
			if ipcStatus.Running {
				out.TUNEnabled = ipcStatus.TUNEnabled
				if ipcStatus.Mode != "" {
					out.Mode = strings.ToLower(ipcStatus.Mode)
				}
				if ipcStatus.ActiveProfile != "" {
					out.ActiveProfileID = ipcStatus.ActiveProfile
				}
			}
		} else {
			out.LastError = err.Error()
		}
	}

	for _, sub := range subs {
		if sub.ID == out.ActiveProfileID {
			out.ActiveProfileName = sub.Name
			break
		}
	}

	return out
}

func (s *KiteService) loadSubscriptionsWithState() ([]SubscriptionItem, profile.State, error) {
	st, err := s.store.State()
	if err != nil {
		return nil, profile.State{}, fmt.Errorf("read profile state: %w", err)
	}
	subs, err := s.store.ListSubscriptions()
	if err != nil {
		return nil, profile.State{}, fmt.Errorf("list subscriptions: %w", err)
	}

	items := make([]SubscriptionItem, 0, len(subs))
	for _, sub := range subs {
		items = append(items, s.toSubscriptionItem(sub, st.ActiveProfileID))
	}
	return items, st, nil
}

func (s *KiteService) findSubscription(id string) (profile.Subscription, profile.State, error) {
	st, err := s.store.State()
	if err != nil {
		return profile.Subscription{}, profile.State{}, fmt.Errorf("read profile state: %w", err)
	}
	subs, err := s.store.ListSubscriptions()
	if err != nil {
		return profile.Subscription{}, profile.State{}, fmt.Errorf("list subscriptions: %w", err)
	}
	for _, sub := range subs {
		if sub.ID == id {
			return sub, st, nil
		}
	}
	return profile.Subscription{}, profile.State{}, fmt.Errorf("find subscription %s: %w", id, profile.ErrNotFound)
}

func (s *KiteService) toSubscriptionItem(sub profile.Subscription, activeID string) SubscriptionItem {
	updatedAt := ""
	if !sub.UpdatedAt.IsZero() {
		updatedAt = sub.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return SubscriptionItem{
		ID:        sub.ID,
		Name:      sub.Name,
		URL:       sub.URL,
		Format:    sub.Format,
		UseProxy:  sub.UseProxy,
		NodeCount: sub.NodeCount,
		UpdatedAt: updatedAt,
		Applied:   sub.ID == activeID,
		HasDraft:  s.store.HasDraft(sub.ID),
		LastError: sub.LastError,
	}
}

func (s *KiteService) proxyURLForMode(st profile.State, useProxy bool) string {
	if !useProxy {
		return ""
	}
	port := st.MixedPort
	if port <= 0 {
		port = profile.DefaultMixedPort
	}
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

func emptyAppActivitySnapshot() ActivitySnapshot {
	return ActivitySnapshot{
		Running:     false,
		Connections: []ConnectionSummary{},
		ByClient:    []TrafficBucket{},
		ByDomain:    []TrafficBucket{},
		ByPolicy:    []TrafficBucket{},
	}
}

func mapIPCActivity(raw ipc.ActivityResponse) ActivitySnapshot {
	conns := make([]ConnectionSummary, 0, len(raw.Connections))
	for _, c := range raw.Connections {
		chain := c.Chain
		if chain == nil {
			chain = []string{}
		}
		conns = append(conns, ConnectionSummary{
			ID:       c.ID,
			Host:     c.Host,
			Process:  c.Process,
			Rule:     c.Rule,
			Outbound: c.Outbound,
			Chain:    chain,
			Network:  c.Network,
			Upload:   c.Upload,
			Download: c.Download,
			Start:    c.Start,
		})
	}
	return ActivitySnapshot{
		Running:           raw.Running,
		UploadRate:        raw.UploadRate,
		DownloadRate:      raw.DownloadRate,
		TotalUpload:       raw.TotalUpload,
		TotalDownload:     raw.TotalDownload,
		DirectBytes:       raw.DirectBytes,
		ProxyBytes:        raw.ProxyBytes,
		ActiveConnections: raw.ActiveConnections,
		Connections:       conns,
		ByClient:          mapIPCBuckets(raw.ByClient),
		ByDomain:          mapIPCBuckets(raw.ByDomain),
		ByPolicy:          mapIPCBuckets(raw.ByPolicy),
	}
}

func mapIPCBuckets(in []ipc.TrafficBucket) []TrafficBucket {
	out := make([]TrafficBucket, 0, len(in))
	for _, b := range in {
		out = append(out, TrafficBucket{
			Name:        b.Name,
			Upload:      b.Upload,
			Download:    b.Download,
			Total:       b.Total,
			Connections: b.Connections,
		})
	}
	return out
}

func (s *KiteService) resolveHelperBinary() (string, error) {
	if s.helperBinary != "" {
		abs, err := filepath.Abs(s.helperBinary)
		if err != nil {
			return "", fmt.Errorf("resolve helper binary: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("stat helper binary %s: %w", abs, ErrHelperBinaryNotFound)
		}
		return abs, nil
	}

	execPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	return locateHelperBinary(execPath, runtime.GOOS)
}

// locateHelperBinary 按 mygo 打包布局优先查找 .app/Contents/Resources（macOS），再查找可执行文件同目录。
func locateHelperBinary(execPath, goos string) (string, error) {
	binName := "kite-helper"
	if goos == "windows" {
		binName = "kite-helper.exe"
	}

	execDir := filepath.Dir(execPath)
	candidates := make([]string, 0, 2)
	if goos == "darwin" && filepath.Base(execDir) == "MacOS" && filepath.Base(filepath.Dir(execDir)) == "Contents" {
		// mygo dev / mygo build 在 macOS 下将 mygo.json resources 复制到 .app/Contents/Resources。
		candidates = append(candidates, filepath.Join(filepath.Dir(execDir), "Resources", binName))
	}
	candidates = append(candidates, filepath.Join(execDir, binName))

	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("locate helper in [%s]: %w", strings.Join(candidates, ", "), ErrHelperBinaryNotFound)
}

func (s *KiteService) notifyStateChanged() {
	s.hookMu.RLock()
	fn := s.onStateChange
	s.hookMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func normalizeMode(raw string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch lower {
	case modeRule, modeGlobal, modeDirect:
		return lower, nil
	default:
		return "", fmt.Errorf("normalize mode %q: %w", raw, ErrInvalidMode)
	}
}

func parseSubscriptionFormat(raw string) (subscription.Format, error) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "singbox" {
		return subscription.FormatSingBox, nil
	}
	return subscription.ParseFormat(raw)
}

func countParsedNodes(parsed *subscription.ParseResult) int {
	if len(parsed.Nodes) > 0 {
		return len(parsed.Nodes)
	}
	if len(parsed.NativeConfig) == 0 {
		return 0
	}
	var doc struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(parsed.NativeConfig, &doc); err != nil {
		return 0
	}
	return len(doc.Outbounds)
}
