package core

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashapi"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/rayz2099/kite/internal/mitm"
)

const (
	defaultClashMode          = "rule"
	defaultCacheFile          = "cache.db"
	darwinCacheBaseDir        = "/Library/Application Support/top.linran.kite"
	urlTestConcurrency        = 10
	defaultIfaceWatchInterval = 5 * time.Second
)

// Manager 封装内嵌 sing-box Core 的完整生命周期与运行时控制面。
type Manager struct {
	lifecycleMu    sync.Mutex
	mu             sync.Mutex
	logger         *slog.Logger
	probe          InterfaceProbe
	watchInterval  time.Duration
	instance       *box.Box
	coreCtx        context.Context
	cancel         context.CancelFunc
	history        adapter.URLTestHistoryStorage
	tunEnabled     bool
	hostHasIPv6    bool
	watchTUNIPv6   bool
	activeProfile  string
	startedAt      time.Time
	lastError      string
	lastSampleAt   time.Time
	lastSampleUp   int64
	lastSampleDown int64
	rawConfig      []byte
	ifaceBindings  map[string]string
	watchCancel    context.CancelFunc
	watchWG        sync.WaitGroup
	mitmBuf        *mitm.CaptureBuffer
	mitmWG         sync.WaitGroup
}

// New 创建 Core 管理器，显式注入日志器以避免包级可变状态。
func New(logger *slog.Logger) *Manager {
	discard := slog.New(slog.DiscardHandler)
	log := cmp.Or(logger, discard)
	return &Manager{
		logger:        log,
		probe:         osInterfaceProbe{},
		watchInterval: defaultIfaceWatchInterval,
		mitmBuf:       mitm.NewCaptureBuffer(mitm.DefaultCaptureCapacity),
	}
}

// InterfaceBindings 返回当前生效的动态网卡绑定快照，便于诊断与观测热重载状态。
func (m *Manager) InterfaceBindings() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.ifaceBindings)
}

// Validate 校验 Draft 配置 JSON 是否可被 sing-box 完整解析，避免无效配置影响运行中 Core。
func (m *Manager) Validate(ctx context.Context, configJSON []byte) error {
	probe := m.currentProbe()
	resolved, _, _, err := ResolveConfigInterfaces(configJSON, probe)
	if err != nil {
		return fmt.Errorf("validate config: %w", err)
	}
	_, err = parseOptions(ctx, resolved)
	if err != nil {
		return fmt.Errorf("validate config: %w", err)
	}
	return nil
}

// Start 解析配置并拉起内嵌 sing-box Core，同时启用进程内 ClashAPI 与延迟历史存储。
func (m *Manager) Start(ctx context.Context, profileID string, configJSON []byte) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance != nil {
		return ErrAlreadyRunning
	}
	return m.startLocked(ctx, profileID, configJSON)
}

// Stop 取消 Core 上下文并优雅关闭 sing-box 实例，释放网卡与端口资源。
func (m *Manager) Stop(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stopWatcher()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return ErrNotRunning
	}
	return m.stopLocked()
}

// Reload 先校验新配置再原子替换运行中 Core，确保配置出错时不会中断现有连接。
func (m *Manager) Reload(ctx context.Context, profileID string, configJSON []byte) error {
	err := m.Validate(ctx, configJSON)
	if err != nil {
		return fmt.Errorf("reload config: %w", err)
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stopWatcher()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance != nil {
		stopErr := m.stopLocked()
		if stopErr != nil {
			return fmt.Errorf("reload stop: %w", stopErr)
		}
	}
	return m.startLocked(ctx, profileID, configJSON)
}

// Status 返回当前 Core 的线程安全状态快照。
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return Status{
			Running:   false,
			LastError: m.lastError,
		}
	}

	var mode string
	var modes []string
	clashSrv := service.FromContext[adapter.ClashServer](m.coreCtx)
	if clashSrv != nil {
		mode = clashSrv.Mode()
		rawModes := clashSrv.ModeList()
		modes = slices.Clone(rawModes)
	}

	return Status{
		Running:       true,
		Mode:          mode,
		Modes:         modes,
		TUNEnabled:    m.tunEnabled,
		ActiveProfile: m.activeProfile,
		StartedAt:     m.startedAt,
		LastError:     m.lastError,
	}
}

// SetMode 切换当前运行态的 Outbound Mode，并在模式非法时显式报错。
func (m *Manager) SetMode(mode string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return ErrNotRunning
	}
	if mode == "" {
		return fmt.Errorf("set mode: %w", ErrInvalidMode)
	}

	clashSrv := service.FromContext[adapter.ClashServer](m.coreCtx)
	srv, ok := clashSrv.(*clashapi.Server)
	if !ok || srv == nil {
		return fmt.Errorf("set mode: clash api unavailable: %w", ErrInvalidMode)
	}

	modeList := srv.ModeList()
	matched, found := matchMode(modeList, mode)
	if !found {
		return fmt.Errorf("set mode %q: %w", mode, ErrInvalidMode)
	}
	srv.SetMode(matched)
	return nil
}

// PolicyGroups 汇总所有策略组的选路状态与已缓存的 URL Test 延迟。
func (m *Manager) PolicyGroups() ([]PolicyGroupInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return nil, ErrNotRunning
	}

	outMgr := m.instance.Outbound()
	outbounds := outMgr.Outbounds()
	history := m.historyStorageLocked()
	groups := make([]PolicyGroupInfo, 0)

	for _, out := range outbounds {
		grp, ok := out.(adapter.OutboundGroup)
		if !ok {
			continue
		}
		rawAll := grp.All()
		all := slices.Clone(rawAll)
		delays := make(map[string]uint16, len(all))
		if history != nil {
			for _, tag := range all {
				h := history.LoadURLTestHistory(tag)
				if h != nil {
					delays[tag] = h.Delay
				}
			}
		}
		info := PolicyGroupInfo{
			Tag:    grp.Tag(),
			Type:   grp.Type(),
			Now:    grp.Now(),
			All:    all,
			Delays: delays,
		}
		groups = append(groups, info)
	}
	return groups, nil
}

// SelectOutbound 切换指定 Selector 策略组的当前出站节点。
func (m *Manager) SelectOutbound(groupTag, outboundTag string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return ErrNotRunning
	}

	outMgr := m.instance.Outbound()
	out, loaded := outMgr.Outbound(groupTag)
	if !loaded {
		return fmt.Errorf("select outbound in %q: %w", groupTag, ErrGroupNotFound)
	}

	sel, ok := out.(*group.Selector)
	if !ok {
		return fmt.Errorf("select outbound in %q: %w", groupTag, ErrNotSelectable)
	}

	if !sel.SelectOutbound(outboundTag) {
		return fmt.Errorf("select outbound %q in %q: %w", outboundTag, groupTag, ErrOutboundNotFound)
	}
	return nil
}

// URLTestOutbound 对单个出站节点发起 URL Test 并将结果写入延迟历史缓存。
func (m *Manager) URLTestOutbound(ctx context.Context, outboundTag, testURL string) (uint16, error) {
	m.mu.Lock()
	inst := m.instance
	history := m.historyStorageLocked()
	m.mu.Unlock()

	if inst == nil {
		return 0, ErrNotRunning
	}

	outMgr := inst.Outbound()
	out, loaded := outMgr.Outbound(outboundTag)
	if !loaded {
		return 0, fmt.Errorf("urltest outbound %q: %w", outboundTag, ErrOutboundNotFound)
	}

	delay, err := urltest.URLTest(ctx, testURL, out)
	if err != nil {
		return 0, fmt.Errorf("urltest outbound %q: %w", outboundTag, err)
	}

	if history != nil {
		entry := &adapter.URLTestHistory{
			Time:  time.Now(),
			Delay: delay,
		}
		history.StoreURLTestHistory(outboundTag, entry)
	}
	return delay, nil
}

// URLTestGroup 对策略组内节点发起延迟测速，兼容自动测速组与手动选择组。
func (m *Manager) URLTestGroup(ctx context.Context, groupTag, testURL string) (map[string]uint16, error) {
	m.mu.Lock()
	inst := m.instance
	history := m.historyStorageLocked()
	m.mu.Unlock()

	if inst == nil {
		return nil, ErrNotRunning
	}

	outMgr := inst.Outbound()
	out, loaded := outMgr.Outbound(groupTag)
	if !loaded {
		return nil, fmt.Errorf("urltest group %q: %w", groupTag, ErrGroupNotFound)
	}

	if ut, ok := out.(adapter.URLTestGroup); ok {
		delays, err := ut.URLTest(ctx)
		if err != nil {
			return nil, fmt.Errorf("urltest group %q: %w", groupTag, err)
		}
		return maps.Clone(delays), nil
	}

	sel, ok := out.(*group.Selector)
	if !ok {
		return nil, fmt.Errorf("urltest group %q: %w", groupTag, ErrGroupNotFound)
	}

	return m.probeSelector(ctx, inst, history, sel, testURL)
}

func (m *Manager) startLocked(ctx context.Context, profileID string, configJSON []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start core: %w", err)
	}

	resolved, bindings, hasDynamic, err := ResolveConfigInterfaces(configJSON, m.probe)
	if err != nil {
		m.lastError = err.Error()
		return fmt.Errorf("resolve interfaces: %w", err)
	}

	opts, tunEnabled, hostIPv6, hasTUNIPv6, err := prepareCoreOptions(ctx, resolved, m.probe, m.logger)
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	if err := m.startPreparedLocked(profileID, opts, tunEnabled); err != nil {
		return err
	}

	m.rawConfig = slices.Clone(configJSON)
	m.ifaceBindings = maps.Clone(bindings)
	m.hostHasIPv6 = hostIPv6
	m.watchTUNIPv6 = tunEnabled && hasTUNIPv6
	if hasDynamic || m.watchTUNIPv6 {
		m.startWatcherLocked(profileID, m.rawConfig)
	}
	m.logger.Info("core started", "profile", profileID, "tun", tunEnabled, "host_ipv6", hostIPv6, "dynamic_ifaces", hasDynamic)
	return nil
}

func (m *Manager) startPreparedLocked(profileID string, opts option.Options, tunEnabled bool) error {
	baseCtx := context.Background()
	coreCtx, cancel := context.WithCancel(baseCtx)
	coreCtx = prepareContext(coreCtx)

	history := urltest.NewHistoryStorage()
	service.MustRegister[adapter.URLTestHistoryStorage](coreCtx, history)

	boxOpts := box.Options{
		Context: coreCtx,
		Options: opts,
	}
	inst, err := box.New(boxOpts)
	if err != nil {
		cancel()
		m.lastError = err.Error()
		return fmt.Errorf("create core: %w", err)
	}

	err = inst.Start()
	if err != nil {
		cancel()
		m.lastError = err.Error()
		return fmt.Errorf("start core: %w", err)
	}

	m.instance = inst
	m.coreCtx = coreCtx
	m.cancel = cancel
	m.history = history
	m.tunEnabled = tunEnabled
	m.activeProfile = profileID
	m.startedAt = time.Now()
	m.lastError = ""
	m.lastSampleAt = time.Time{}
	m.lastSampleUp = 0
	m.lastSampleDown = 0
	m.startMITMCaptureLocked(coreCtx)
	return nil
}

func (m *Manager) stopLocked() error {
	m.rawConfig = nil
	m.ifaceBindings = nil
	m.hostHasIPv6 = false
	m.watchTUNIPv6 = false
	err := m.stopInstanceLocked()
	if err != nil {
		return err
	}
	m.logger.Info("core stopped")
	return nil
}

func (m *Manager) stopInstanceLocked() error {
	inst := m.instance
	cancel := m.cancel

	m.instance = nil
	m.coreCtx = nil
	m.cancel = nil
	m.history = nil
	m.tunEnabled = false
	m.activeProfile = ""
	m.startedAt = time.Time{}
	m.lastSampleAt = time.Time{}
	m.lastSampleUp = 0
	m.lastSampleDown = 0

	if cancel != nil {
		cancel()
	}
	m.mitmWG.Wait()
	if inst == nil {
		return nil
	}
	err := inst.Close()
	if err != nil {
		m.lastError = err.Error()
		return fmt.Errorf("stop core: %w", err)
	}
	return nil
}

// startWatcherLocked 为包含动态接口绑定的配置启动后台巡检协程，VPN 上下线或 utun 漂移时自动热重载 Core。
func (m *Manager) startWatcherLocked(profileID string, rawConfig []byte) {
	watchCtx, cancel := context.WithCancel(context.Background())
	m.watchCancel = cancel
	interval := m.watchInterval
	if interval <= 0 {
		interval = defaultIfaceWatchInterval
	}

	m.watchWG.Add(1)
	go m.watchInterfaces(watchCtx, profileID, rawConfig, interval)
}

// stopWatcher 在释放锁后等待巡检协程退出，避免与巡检热重载路径发生互斥锁死锁。
func (m *Manager) stopWatcher() {
	m.mu.Lock()
	cancel := m.watchCancel
	m.watchCancel = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.watchWG.Wait()
}

func (m *Manager) watchInterfaces(
	ctx context.Context,
	profileID string,
	rawConfig []byte,
	interval time.Duration,
) {
	defer m.watchWG.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkAndReloadInterfaces(ctx, profileID, rawConfig)
		}
	}
}

func (m *Manager) checkAndReloadInterfaces(ctx context.Context, profileID string, rawConfig []byte) {
	probe := m.currentProbe()
	resolved, newBindings, _, err := ResolveConfigInterfaces(rawConfig, probe)
	if err != nil {
		m.logger.Warn("dynamic interface probe failed", "err", err)
		return
	}

	newHostIPv6, ipv6Err := probeHostGlobalIPv6(probe)
	if ipv6Err != nil {
		m.logger.Warn("host ipv6 probe failed", "err", ipv6Err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if ctx.Err() != nil || m.instance == nil {
		return
	}
	bindingsChanged := !maps.Equal(m.ifaceBindings, newBindings)
	ipv6Changed := m.watchTUNIPv6 && ipv6Err == nil && m.hostHasIPv6 != newHostIPv6
	if !bindingsChanged && !ipv6Changed {
		return
	}

	oldBindings := maps.Clone(m.ifaceBindings)
	oldHostIPv6 := m.hostHasIPv6
	opts, tunEnabled, hostIPv6, _, prepErr := prepareCoreOptions(ctx, resolved, probe, m.logger)
	if prepErr != nil {
		m.lastError = prepErr.Error()
		m.logger.Error("prepare auto-reload config failed", "err", prepErr)
		return
	}

	m.logger.Info(
		"network state changed, auto-reloading core",
		"profile", profileID,
		"old_bindings", oldBindings,
		"new_bindings", newBindings,
		"old_host_ipv6", oldHostIPv6,
		"new_host_ipv6", hostIPv6,
	)

	if stopErr := m.stopInstanceLocked(); stopErr != nil {
		m.logger.Error("stop core for auto-reload failed", "err", stopErr)
		return
	}
	if startErr := m.startPreparedLocked(profileID, opts, tunEnabled); startErr != nil {
		m.logger.Error("start core for auto-reload failed", "err", startErr)
		return
	}
	m.ifaceBindings = maps.Clone(newBindings)
	m.hostHasIPv6 = hostIPv6
}

func (m *Manager) currentProbe() InterfaceProbe {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.probe
}

func prepareCoreOptions(
	ctx context.Context,
	configJSON []byte,
	probe InterfaceProbe,
	logger *slog.Logger,
) (opts option.Options, tunEnabled bool, hostIPv6 bool, hasTUNIPv6 bool, err error) {
	opts, err = parseOptions(ctx, configJSON)
	if err != nil {
		return option.Options{}, false, false, false, fmt.Errorf("parse config: %w", err)
	}

	tunEnabled = hasTUNInbound(opts.Inbounds)
	hasTUNIPv6 = hasTUNIPv6Address(opts.Inbounds)
	hostIPv6, probeErr := probeHostGlobalIPv6(probe)
	if probeErr != nil {
		if logger != nil {
			logger.Warn("probe host ipv6 failed, treating as ipv4-only", "err", probeErr)
		}
		hostIPv6 = false
	}
	if !hostIPv6 {
		// 宿主机无公网 IPv6 出口时移除 TUN 的 IPv6 前缀，防止客户端看到假双栈地址后直连 IPv6 被 TUN 本地 SYN-ACK 截胡导致黑洞。
		if tunEnabled {
			stripTUNIPv6Addresses(&opts)
		}
		downgradeDirectIPv6Strategy(&opts)
	}
	ensureClashAPI(&opts)
	if err := resolveCacheFilePath(&opts); err != nil {
		return option.Options{}, false, false, false, fmt.Errorf("prepare cache file: %w", err)
	}
	return opts, tunEnabled, hostIPv6, hasTUNIPv6, nil
}

func (m *Manager) historyStorageLocked() adapter.URLTestHistoryStorage {
	if m.coreCtx != nil {
		clashSrv := service.FromContext[adapter.ClashServer](m.coreCtx)
		if clashSrv != nil {
			hs := clashSrv.HistoryStorage()
			if hs != nil {
				return hs
			}
		}
	}
	return m.history
}

func (m *Manager) probeSelector(
	ctx context.Context,
	inst *box.Box,
	history adapter.URLTestHistoryStorage,
	sel *group.Selector,
	testURL string,
) (map[string]uint16, error) {
	tags := slices.Clone(sel.All())
	results := make(map[string]uint16, len(tags))
	outMgr := inst.Outbound()

	var resMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, urlTestConcurrency)

	for _, tag := range tags {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil, fmt.Errorf("urltest group %q: %w", sel.Tag(), ctx.Err())
		case sem <- struct{}{}:
		}

		member, loaded := outMgr.Outbound(tag)
		if !loaded {
			<-sem
			continue
		}

		wg.Add(1)
		go func(memberTag string, detour adapter.Outbound) {
			defer wg.Done()
			defer func() { <-sem }()

			delay, err := urltest.URLTest(ctx, testURL, detour)
			if err != nil {
				m.logger.Debug("urltest member unreachable", "tag", memberTag, "err", err)
				return
			}

			if history != nil {
				entry := &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: delay,
				}
				history.StoreURLTestHistory(memberTag, entry)
			}

			resMu.Lock()
			results[memberTag] = delay
			resMu.Unlock()
		}(tag, member)
	}

	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("urltest group %q: %w", sel.Tag(), err)
	}
	return results, nil
}

func prepareContext(ctx context.Context) context.Context {
	regCtx := service.ContextWithDefaultRegistry(ctx)
	return include.Context(regCtx)
}

func parseOptions(ctx context.Context, configJSON []byte) (option.Options, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parseCtx := prepareContext(ctx)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](parseCtx, configJSON)
	if err != nil {
		return option.Options{}, err
	}
	return opts, nil
}

func hasTUNInbound(inbounds []option.Inbound) bool {
	for _, in := range inbounds {
		if in.Type == C.TypeTun {
			return true
		}
	}
	return false
}

// isLinuxIPv6Disabled 仅检查全局 all.disable_ipv6：default.disable_ipv6=1（如 Nomad/Docker 配置）
// 不会禁用物理网卡 IPv6，此时应由 TUN 创建阶段仅对自身网卡开启 IPv6，避免误剥离导致泄漏。
func isLinuxIPv6Disabled(readFile func(string) ([]byte, error)) bool {
	data, err := readFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1"
}

func hasTUNIPv6Address(inbounds []option.Inbound) bool {
	for _, in := range inbounds {
		if in.Type != C.TypeTun {
			continue
		}
		tunOpts, ok := in.Options.(*option.TunInboundOptions)
		if !ok || tunOpts == nil {
			continue
		}
		for _, pfx := range tunOpts.Address {
			if pfx.Addr().Is6() {
				return true
			}
		}
		//nolint:staticcheck
		if len(tunOpts.Inet6Address) > 0 {
			return true
		}
	}
	return false
}

// downgradeDirectIPv6Strategy 在宿主机无公网 IPv6 出口时，将 direct 出站域名解析策略降级为 ipv4_only，
// 避免用户开启 Prefer IPv6（走代理节点访问海外 IPv6）时把国内直连域名拖进 IPv6 黑洞。
func downgradeDirectIPv6Strategy(opts *option.Options) {
	if opts == nil {
		return
	}
	for i := range opts.Outbounds {
		if opts.Outbounds[i].Type != C.TypeDirect {
			continue
		}
		directOpts, ok := opts.Outbounds[i].Options.(*option.DirectOutboundOptions)
		if !ok || directOpts == nil || directOpts.DomainResolver == nil {
			continue
		}
		directOpts.DomainResolver.Strategy = option.DomainStrategy(C.DomainStrategyIPv4Only)
	}
}

func stripTUNIPv6Addresses(opts *option.Options) {
	if opts == nil {
		return
	}
	for i := range opts.Inbounds {
		if opts.Inbounds[i].Type != C.TypeTun {
			continue
		}
		tunOpts, ok := opts.Inbounds[i].Options.(*option.TunInboundOptions)
		if !ok || tunOpts == nil {
			continue
		}
		if len(tunOpts.Address) > 0 {
			kept := make([]netip.Prefix, 0, len(tunOpts.Address))
			for _, pfx := range tunOpts.Address {
				if pfx.Addr().Is4() {
					kept = append(kept, pfx)
				}
			}
			tunOpts.Address = kept
		}
		//nolint:staticcheck
		tunOpts.Inet6Address = nil
	}
}

func ensureClashAPI(opts *option.Options) {
	if opts.Experimental == nil {
		opts.Experimental = &option.ExperimentalOptions{}
	}
	if opts.Experimental.ClashAPI == nil {
		opts.Experimental.ClashAPI = &option.ClashAPIOptions{
			DefaultMode: defaultClashMode,
		}
	}
}

// resolveCacheFilePath 将启用中的相对或空 cache_file.path 解析为绝对路径并确保父目录存在，避免守护进程在只读根目录启动失败。
func resolveCacheFilePath(opts *option.Options) error {
	if opts.Experimental == nil || opts.Experimental.CacheFile == nil || !opts.Experimental.CacheFile.Enabled {
		return nil
	}

	rawPath := strings.TrimSpace(opts.Experimental.CacheFile.Path)
	if rawPath == "" {
		rawPath = defaultCacheFile
	}

	var wd string
	if !filepath.IsAbs(rawPath) {
		var err error
		wd, err = os.Getwd()
		if err != nil {
			return fmt.Errorf("get working directory: %w", err)
		}
	}

	absPath := resolveCacheTargetPath(rawPath, wd, runtime.GOOS)
	parentDir := filepath.Dir(absPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create cache dir %q: %w", parentDir, err)
	}

	opts.Experimental.CacheFile.Path = absPath
	return nil
}

// resolveCacheTargetPath 在相对路径遇上只读根目录（如 macOS LaunchDaemon 的 CWD=/）时重定向到系统可写数据目录。
func resolveCacheTargetPath(rawPath, wd, goos string) string {
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(rawPath)
	}
	baseDir := wd
	if filepath.Clean(wd) == string(filepath.Separator) {
		if goos == "darwin" {
			baseDir = darwinCacheBaseDir
		} else {
			baseDir = os.TempDir()
		}
	}
	return filepath.Clean(filepath.Join(baseDir, rawPath))
}

func matchMode(modeList []string, target string) (string, bool) {
	for _, m := range modeList {
		if strings.EqualFold(m, target) {
			return m, true
		}
	}
	return "", false
}
