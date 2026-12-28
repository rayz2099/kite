package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rayz2099/kite/internal/agent"
	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/helper"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/rule"
	"github.com/rayz2099/kite/internal/ruleset"
	"github.com/rayz2099/kite/internal/subscription"
)

const (
	// DefaultVersion 为 Kite 桌面端与内置服务的默认版本号。
	DefaultVersion = "0.0.3"

	modeRule   = "rule"
	modeGlobal = "global"
	modeDirect = "direct"

	helperReadyTimeout = 5 * time.Second
	helperPollInterval = 200 * time.Millisecond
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
	IPCClient        *ipc.Client
	Store            *profile.Store
	RuleStore        *rule.Store
	DNSStore         *dns.Store
	RuleSetManager   *ruleset.Manager
	MITMStore        *mitm.Store
	MITMCA           *mitm.CAManager
	Fetcher          *subscription.Fetcher
	Logger        *slog.Logger
	Platform      string
	Version       string
	HelperBinary  string
	LogDir        string
	GUILogPath    string
	HelperLogPath string
	SetLogLevel      func(level string) error
	Desktop          DesktopRuntime
	SystemProxy      SystemProxyController
	InstallFn        func(ctx context.Context, binaryPath string) error
	UninstallFn   func(ctx context.Context) error
	IsInstalled   func() bool
	UpdateAPIURL     string
	UpdateHTTPClient *http.Client
	OpenURLFn        func(ctx context.Context, rawURL string) error
	ApplyUpdateFn    func(ctx context.Context, installerPath, currentExecPath string) error
	OnStateChange    func()
}

// KiteService 是暴露给 mygo WebView 与原生托盘的 GUI 应用服务，负责编排订阅、Profile 与 Helper IPC。
type KiteService struct {
	ipc              *ipc.Client
	store            *profile.Store
	ruleStore        *rule.Store
	dnsStore         *dns.Store
	ruleSetMgr       *ruleset.Manager
	mitmStore        *mitm.Store
	mitmCA           *mitm.CAManager
	mitmOnboarding   *mitm.OnboardingServer
	mitmMu           sync.Mutex
	agentStore       *agent.Store
	agentHTTP        *agent.HTTPServer
	agentHTTPMu      sync.Mutex
	agentTokenMu     sync.RWMutex
	agentTokenCached string
	fetcher          *subscription.Fetcher
	logger           *slog.Logger
	platform         string
	version          string
	helperBinary     string
	logDir           string
	guiLogPath       string
	helperLogPath    string
	setLogLevel      func(level string) error
	desktop          DesktopRuntime
	sysProxy         SystemProxyController
	installFn        func(ctx context.Context, binaryPath string) error
	uninstallFn      func(ctx context.Context) error
	isInstalled      func() bool
	updateAPIURL     string
	updateHTTPClient *http.Client
	openURLFn        func(ctx context.Context, rawURL string) error
	applyUpdateFn    func(ctx context.Context, installerPath, currentExecPath string) error

	hookMu        sync.RWMutex
	onStateChange func()

	updateMu     sync.RWMutex
	latestUpdate *UpdateInfo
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
		desktop = noopDesktopRuntime{}
	}
	sysProxy := cfg.SystemProxy
	if sysProxy == nil {
		sysProxy = newDefaultSystemProxyController()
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
	updateAPIURL := cmp.Or(strings.TrimSpace(cfg.UpdateAPIURL), githubReleasesFeedURL)
	openURLFn := cfg.OpenURLFn
	if openURLFn == nil {
		openURLFn = openBrowserURL
	}
	applyUpdateFn := cfg.ApplyUpdateFn
	if applyUpdateFn == nil {
		applyUpdateFn = applyDownloadedUpdate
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

	dataDir := cfg.Store.DataDir()
	ruleStore := cfg.RuleStore
	if ruleStore == nil {
		var err error
		ruleStore, err = rule.NewStore(dataDir)
		if err != nil {
			return nil, fmt.Errorf("init rule store: %w", err)
		}
	}
	dnsStore := cfg.DNSStore
	if dnsStore == nil {
		var err error
		dnsStore, err = dns.NewStore(dataDir)
		if err != nil {
			return nil, fmt.Errorf("init dns store: %w", err)
		}
	}
	ruleSetMgr := cfg.RuleSetManager
	if ruleSetMgr == nil {
		var err error
		ruleSetMgr, err = ruleset.NewManager(dataDir, fetcher, logger)
		if err != nil {
			return nil, fmt.Errorf("init ruleset manager: %w", err)
		}
	}
	mitmStore := cfg.MITMStore
	if mitmStore == nil {
		var err error
		mitmStore, err = mitm.NewStore(dataDir)
		if err != nil {
			return nil, fmt.Errorf("init mitm store: %w", err)
		}
	}
	mitmCA := cfg.MITMCA
	if mitmCA == nil {
		var err error
		mitmCA, err = mitm.NewCAManager(dataDir)
		if err != nil {
			return nil, fmt.Errorf("init mitm ca manager: %w", err)
		}
	}
	agentStore, err := agent.NewStore(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init agent store: %w", err)
	}

	svc := &KiteService{
		ipc:              cfg.IPCClient,
		store:            cfg.Store,
		ruleStore:        ruleStore,
		dnsStore:         dnsStore,
		ruleSetMgr:       ruleSetMgr,
		mitmStore:        mitmStore,
		mitmCA:           mitmCA,
		mitmOnboarding:   mitm.NewOnboardingServer(mitmCA),
		agentStore:       agentStore,
		fetcher:          fetcher,
		logger:           logger,
		platform:         platform,
		version:          version,
		helperBinary:     strings.TrimSpace(cfg.HelperBinary),
		logDir:           logDir,
		guiLogPath:       guiLogPath,
		helperLogPath:    helperLogPath,
		setLogLevel:      cfg.SetLogLevel,
		desktop:          desktop,
		sysProxy:         sysProxy,
		installFn:        installFn,
		uninstallFn:      uninstallFn,
		isInstalled:      isInstalled,
		updateAPIURL:     updateAPIURL,
		updateHTTPClient: cfg.UpdateHTTPClient,
		openURLFn:        openURLFn,
		applyUpdateFn:    applyUpdateFn,
		onStateChange:    cfg.OnStateChange,
	}
	if mcpSrv, mcpErr := svc.NewMCPServer(); mcpErr == nil {
		svc.agentHTTP = agent.NewHTTPServer(mcpSrv, svc.currentAgentToken, version)
	}
	return svc, nil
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

// NotifyExternalChange 通知外部观察者（如桌面托盘与前端订阅状态刷新）应用状态已由外部进程更新。
func (s *KiteService) NotifyExternalChange() {
	s.notifyStateChanged()
}

// GetState 聚合 Helper 运行态、策略组列表与订阅列表，即使 Helper 未运行也能安全返回本地视图。
func (s *KiteService) GetState(ctx context.Context) (AppState, error) {
	subs, st, err := s.loadSubscriptionsWithState()
	if err != nil {
		return AppState{}, err
	}

	health, healthErr := s.ipc.Health(ctx)
	helperRunning := healthErr == nil
	helperVersion := ""
	helperNeedsUpdate := false
	if helperRunning {
		helperVersion = strings.TrimSpace(health.Version)
		helperNeedsUpdate = isHelperVersionMismatch(helperVersion, s.version)
	}

	coreStatus := s.buildCoreStatusWithHealth(ctx, st, subs, helperRunning)
	groups := make([]PolicyGroup, 0)
	if coreStatus.Running {
		fetchedGroups, groupErr := s.fetchPolicyGroups(ctx)
		if groupErr == nil {
			groups = fetchedGroups
		}
	}

	return AppState{
		Version:            s.version,
		HelperVersion:      helperVersion,
		HelperNeedsUpdate:  helperNeedsUpdate,
		SystemProxyEnabled: st.SystemProxyEnabled,
		Core:               coreStatus,
		Groups:             groups,
		Subscriptions:      subs,
		LatestUpdate:       s.cachedUpdate(),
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
	if st.SystemProxyEnabled {
		if err := s.syncSystemProxy(ctx, true, st.MixedPort); err != nil {
			return CoreStatus{}, err
		}
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

// StopCore 请求特权 Helper 停止运行中的 Core。
func (s *KiteService) StopCore(ctx context.Context) (CoreStatus, error) {
	st, _ := s.store.State()
	if err := s.ipc.StopCore(ctx); err != nil {
		return CoreStatus{}, fmt.Errorf("stop core: %w", err)
	}
	if st.SystemProxyEnabled {
		if err := s.syncSystemProxy(ctx, false, st.MixedPort); err != nil {
			return CoreStatus{}, err
		}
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
	if nextState.SystemProxyEnabled {
		if err := s.syncSystemProxy(ctx, true, nextState.MixedPort); err != nil {
			return CoreStatus{}, err
		}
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

	// 先同步给运行中的 Helper，避免 IPC 拒绝切换时 state.json 与实际 Core 模式失同步。
	helperStatus, statusErr := s.ipc.Status(ctx)
	if statusErr == nil && helperStatus.Running {
		req := ipc.ModeRequest{Mode: normalized}
		if err := s.ipc.SetMode(ctx, req); err != nil {
			return CoreStatus{}, fmt.Errorf("apply mode to helper: %w", err)
		}
	}

	st.Mode = normalized
	if err := s.store.SaveState(st); err != nil {
		return CoreStatus{}, fmt.Errorf("save mode state: %w", err)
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

// MatchRoute 对运行中的 Core 发起实时路由匹配与 DNS 解析诊断，供前端诊断面板展示命中规则与策略链。
func (s *KiteService) MatchRoute(
	ctx context.Context,
	target string,
	port uint16,
	network string,
) (RouteMatchResult, error) {
	req := ipc.RouteMatchRequest{
		Target:  target,
		Port:    port,
		Network: network,
	}
	resp, err := s.ipc.MatchRoute(ctx, req)
	if err != nil {
		return RouteMatchResult{}, fmt.Errorf("match route: %w", err)
	}
	return mapIPCRouteMatch(resp), nil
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

// InstallHelper 定位打包资源或同目录的 kite-helper 可执行文件并触发系统级特权安装；若安装前 Core 正在运行，等待新 Helper 就绪后自动恢复连接。
func (s *KiteService) InstallHelper(ctx context.Context) error {
	binPath, err := s.resolveHelperBinary()
	if err != nil {
		s.logger.ErrorContext(ctx, "resolve helper binary failed", slog.Any("err", err))
		return err
	}

	prevStatus, statusErr := s.ipc.Status(ctx)
	wasRunning := statusErr == nil && prevStatus.Running

	if err := s.installFn(ctx, binPath); err != nil {
		s.logger.ErrorContext(ctx, "install helper failed", slog.String("binary", binPath), slog.Any("err", err))
		return fmt.Errorf("install helper: %w", err)
	}

	if err := s.waitForHelperReady(ctx, helperReadyTimeout, helperPollInterval); err != nil {
		s.logger.ErrorContext(ctx, "helper did not become ready after install", slog.Any("err", err))
	} else if wasRunning {
		if st, stErr := s.store.State(); stErr == nil && st.ActiveProfileID != "" {
			if _, startErr := s.StartCore(ctx); startErr != nil {
				s.logger.WarnContext(ctx, "restore core after helper install", slog.Any("err", startErr))
			}
		}
	}

	s.notifyStateChanged()
	return nil
}

func (s *KiteService) waitForHelperReady(ctx context.Context, timeout, interval time.Duration) error {
	if s.ipc.Ping(ctx) == nil {
		return nil
	}

	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-deadlineCtx.Done():
			return deadlineCtx.Err()
		case <-ticker.C:
			if s.ipc.Ping(deadlineCtx) == nil {
				return nil
			}
		}
	}
}

func isHelperVersionMismatch(helperVersion, appVersion string) bool {
	normalizedHelper := strings.TrimPrefix(strings.TrimSpace(helperVersion), "v")
	normalizedApp := strings.TrimPrefix(strings.TrimSpace(appVersion), "v")
	return normalizedHelper != normalizedApp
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

// syncSystemProxy 将桌面会话系统代理状态同步到平台控制器（Linux 写入 KDE/GNOME，其他平台为空操作）。
func (s *KiteService) syncSystemProxy(ctx context.Context, enabled bool, mixedPort int) error {
	if s.sysProxy == nil {
		return nil
	}
	port := mixedPort
	if port <= 0 {
		port = profile.DefaultMixedPort
	}
	if err := s.sysProxy.Apply(ctx, enabled, defaultSystemProxyHost, port); err != nil {
		return fmt.Errorf("apply system proxy: %w", err)
	}
	return nil
}

func (s *KiteService) synthesizeParsed(parsed *subscription.ParseResult, tunEnabled, useKiteRules bool) ([]byte, error) {
	dataDir, err := s.ensureDataDir()
	if err != nil {
		return nil, err
	}
	var (
		allowLAN    bool
		vpnCompat   = true
		excludeCIDR []string
		intDomains  []string
		bypassProcs []string
	)
	if st, stErr := s.store.State(); stErr == nil {
		allowLAN = st.AllowLAN
		vpnCompat = st.VPNCompatEnabled()
		excludeCIDR = st.VPNExcludeCIDRs
		intDomains = st.VPNInternalDomains
		bypassProcs = st.VPNBypassProcesses
	}
	opts := profile.SynthOptions{
		Platform:           s.platform,
		TUNEnabled:         tunEnabled,
		AllowLAN:           allowLAN,
		DataDir:            dataDir,
		Nodes:              parsed.Nodes,
		NativeConfig:       parsed.NativeConfig,
		VPNCompat:          vpnCompat,
		VPNExcludeCIDRs:    excludeCIDR,
		VPNInternalDomains: intDomains,
		VPNBypassProcesses: bypassProcs,
	}
	if useKiteRules {
		if err := s.attachKiteRuleInputs(&opts); err != nil {
			return nil, err
		}
	}
	data, err := profile.Synthesize(opts)
	if err != nil {
		return nil, fmt.Errorf("synthesize profile: %w", err)
	}
	return data, nil
}

// deriveRuntimeConfig 基于 canonical Applied 配置按当前本地设置（TUN、系统代理、端口、模式、数据目录与 Kite 分流规则）派生发往 Helper 的运行时配置。
func (s *KiteService) deriveRuntimeConfig(canonical []byte, st profile.State) ([]byte, error) {
	dataDir, err := s.ensureDataDir()
	if err != nil {
		return nil, err
	}
	opts := profile.SynthOptions{
		Platform:           s.platform,
		TUNEnabled:         st.TUNEnabled,
		SystemProxyEnabled: st.SystemProxyEnabled,
		AllowLAN:           st.AllowLAN,
		MixedPort:          st.MixedPort,
		Mode:               st.Mode,
		DataDir:            dataDir,
		NativeConfig:       canonical,
		VPNCompat:          st.VPNCompatEnabled(),
		VPNExcludeCIDRs:    st.VPNExcludeCIDRs,
		VPNInternalDomains: st.VPNInternalDomains,
		VPNBypassProcesses: st.VPNBypassProcesses,
	}
	if s.subscriptionUsesKiteRules(st.ActiveProfileID) {
		if err := s.attachKiteRuleInputs(&opts); err != nil {
			return nil, err
		}
	}
	if err := s.attachMITMConfig(&opts); err != nil {
		return nil, err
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
	helperRunning := s.ipc.Ping(ctx) == nil
	return s.buildCoreStatusWithHealth(ctx, st, subs, helperRunning)
}

func (s *KiteService) buildCoreStatusWithHealth(
	ctx context.Context,
	st profile.State,
	subs []SubscriptionItem,
	helperRunning bool,
) CoreStatus {
	installed := s.isInstalled()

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

func emptyAppActivitySnapshot() ActivitySnapshot {
	return ActivitySnapshot{
		Running:           false,
		Connections:       []ConnectionSummary{},
		RecentConnections: []ConnectionSummary{},
		ByClient:          []TrafficBucket{},
		ByDomain:          []TrafficBucket{},
		ByPolicy:          []TrafficBucket{},
	}
}

func mapIPCActivity(raw ipc.ActivityResponse) ActivitySnapshot {
	return ActivitySnapshot{
		Running:           raw.Running,
		UploadRate:        raw.UploadRate,
		DownloadRate:      raw.DownloadRate,
		TotalUpload:       raw.TotalUpload,
		TotalDownload:     raw.TotalDownload,
		DirectBytes:       raw.DirectBytes,
		ProxyBytes:        raw.ProxyBytes,
		ActiveConnections: raw.ActiveConnections,
		Connections:       mapIPCConnections(raw.Connections),
		RecentConnections: mapIPCConnections(raw.RecentConnections),
		ByClient:          mapIPCBuckets(raw.ByClient),
		ByDomain:          mapIPCBuckets(raw.ByDomain),
		ByPolicy:          mapIPCBuckets(raw.ByPolicy),
	}
}

func mapIPCConnections(in []ipc.ConnectionSummary) []ConnectionSummary {
	out := make([]ConnectionSummary, 0, len(in))
	for _, c := range in {
		chain := c.Chain
		if chain == nil {
			chain = []string{}
		}
		out = append(out, ConnectionSummary{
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
	return out
}

func mapIPCRouteMatch(raw ipc.RouteMatchResponse) RouteMatchResult {
	chain := raw.Chain
	if chain == nil {
		chain = []string{}
	}
	ips := raw.ResolvedIPs
	if ips == nil {
		ips = []string{}
	}
	return RouteMatchResult{
		Target:      raw.Target,
		Host:        raw.Host,
		Port:        raw.Port,
		Network:     raw.Network,
		Mode:        raw.Mode,
		MatchedRule: raw.MatchedRule,
		Action:      raw.Action,
		Outbound:    raw.Outbound,
		Chain:       chain,
		ResolvedIPs: ips,
		DNSError:    raw.DNSError,
		ElapsedMs:   raw.ElapsedMs,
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
