package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rayz2099/kite/internal/core"
	"github.com/rayz2099/kite/internal/subscription"
)

const (
	appliedSubFileName = "sub-raw.json"
	appliedCfgFileName = "active-core.json"
	metaFileName       = "router-meta.json"
	healthCheckTimeout = 10 * time.Second
	defaultTestURL     = "https://www.gstatic.com/generate_204"
)

type routerMeta struct {
	NodeCount    int       `json:"nodeCount"`
	SubUpdatedAt time.Time `json:"subUpdatedAt"`
	LastSubError string    `json:"lastSubError,omitempty"`
}

// StatusSnapshot 描述路由器守护进程对外暴露的实时状态。
type StatusSnapshot struct {
	Version       string    `json:"version"`
	Running       bool      `json:"running"`
	Mode          string    `json:"mode"`
	Modes         []string  `json:"modes"`
	ProxyMode     string    `json:"proxyMode"`
	TProxyEnabled bool      `json:"tproxyEnabled"`
	DNSEnabled    bool      `json:"dnsEnabled"`
	FakeIPEnabled bool      `json:"fakeIpEnabled"`
	SubURL        string    `json:"subUrl"`
	NodeCount     int       `json:"nodeCount"`
	SubUpdatedAt  time.Time `json:"subUpdatedAt,omitempty"`
	LastSubError  string    `json:"lastSubError,omitempty"`
	RSSMB         float64   `json:"rssMB"`
	GoHeapAllocMB float64   `json:"goHeapAllocMB"`
	Goroutines    int       `json:"goroutines"`
	UptimeSeconds int64     `json:"uptimeSeconds"`
	LastCoreError string    `json:"lastCoreError,omitempty"`
	MixedPort     int       `json:"mixedPort"`
	TProxyPort    int       `json:"tproxyPort"`
	DNSPort       int       `json:"dnsPort"`
	LanIface      string    `json:"lanIface"`
}

// Daemon 编排内嵌 sing-box Core、订阅自动更新、健康检查与透明代理防火墙生命周期。
type Daemon struct {
	mu      sync.Mutex
	cfgPath string
	cfg     Config
	version string
	logger  *slog.Logger
	mgr     *core.Manager
	fetcher *subscription.Fetcher
	meta    routerMeta

	tproxyActive bool
	dnsActive    bool
	startedAt    time.Time

	updateCancel context.CancelFunc
	wg           sync.WaitGroup
}

// NewDaemon 构造路由器守护进程实例，所有依赖均显式注入。
func NewDaemon(cfgPath string, cfg Config, version string, logger *slog.Logger) *Daemon {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	return &Daemon{
		cfgPath: cfgPath,
		cfg:     cfg.Normalize(),
		version: version,
		logger:  logger,
		mgr:     core.New(logger),
		fetcher: subscription.NewFetcher(client),
	}
}

// Start 先拉起并校验 Core 健康状态，再挂载防火墙与 dnsmasq 转发，确保网络不会因配置错误中断。
func (d *Daemon) Start(ctx context.Context) error {
	if err := os.MkdirAll(d.cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir %s: %w", d.cfg.DataDir, err)
	}
	d.loadMeta()

	rawSub, err := d.loadOrFetchSubscription(ctx)
	if err != nil {
		return err
	}
	synthCfg, err := SynthesizeConfig(rawSub, d.cfg)
	if err != nil {
		return err
	}
	if err := d.mgr.Validate(ctx, synthCfg); err != nil {
		return fmt.Errorf("validate initial core config: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(d.cfg.DataDir, appliedCfgFileName), synthCfg, 0o600); err != nil {
		return err
	}

	if err := d.mgr.Start(ctx, "router", synthCfg); err != nil {
		return fmt.Errorf("start core: %w", err)
	}
	d.startedAt = time.Now()

	if err := d.waitCoreHealthy(ctx); err != nil {
		_ = d.mgr.Stop(context.Background())
		return fmt.Errorf("core health check: %w", err)
	}

	if d.cfg.TProxyEnabled {
		if err := TuneKernelBuffers(ctx); err != nil {
			d.logger.Warn("tune kernel buffers skipped", "err", err)
		}
		if n, err := LoadCNIPSet(ctx, d.cfg.DataDir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				d.logger.Warn("load cn ipset skipped", "err", err)
			}
		} else {
			d.logger.Info("loaded cn ipset for hardware offload", "entries", n)
		}
		if err := applyTransparentProxy(ctx, d.cfg); err != nil {
			_ = d.mgr.Stop(context.Background())
			return err
		}
		d.mu.Lock()
		d.tproxyActive = true
		d.mu.Unlock()
	}

	if d.cfg.DNSRedirectEnabled {
		if err := ApplyDNSRedirect(ctx, d.cfg.DNSPort); err != nil {
			_ = cleanupTransparentProxy(context.Background(), d.cfg.ProxyMode)
			d.mu.Lock()
			d.tproxyActive = false
			d.mu.Unlock()
			_ = d.mgr.Stop(context.Background())
			return err
		}
		d.mu.Lock()
		d.dnsActive = true
		d.mu.Unlock()
	}

	// 启动订阅定时更新协程，受 ctx 与 wg 管控，退出时可干净等待结束。
	loopCtx, cancel := context.WithCancel(ctx)
	d.mu.Lock()
	d.updateCancel = cancel
	d.mu.Unlock()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.autoUpdateLoop(loopCtx)
	}()

	return nil
}

// Stop 按安全顺序退出：先撤除 dnsmasq 与 iptables 恢复原厂转发，再停止定时任务与 Core。
func (d *Daemon) Stop(ctx context.Context) error {
	d.mu.Lock()
	cancel := d.updateCancel
	d.updateCancel = nil
	tproxyOn := d.tproxyActive
	dnsOn := d.dnsActive
	d.tproxyActive = false
	d.dnsActive = false
	d.mu.Unlock()

	if dnsOn {
		if err := CleanupDNSRedirect(ctx); err != nil {
			d.logger.Warn("cleanup dns redirect failed", "err", err)
		}
	}
	if tproxyOn {
		if err := cleanupTransparentProxy(ctx, d.cfg.ProxyMode); err != nil {
			d.logger.Warn("cleanup transparent proxy failed", "proxyMode", d.cfg.ProxyMode, "err", err)
		}
	}

	if cancel != nil {
		cancel()
	}
	d.wg.Wait()

	if err := d.mgr.Stop(ctx); err != nil && !errors.Is(err, core.ErrNotRunning) {
		return err
	}
	return nil
}

// Status 返回当前 Core、防火墙、订阅与内存占用的聚合快照。
func (d *Daemon) Status() StatusSnapshot {
	st := d.mgr.Status()
	d.mu.Lock()
	cfg := d.cfg
	meta := d.meta
	tproxyOn := d.tproxyActive
	dnsOn := d.dnsActive
	started := d.startedAt
	d.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	uptime := int64(0)
	if !started.IsZero() {
		uptime = int64(time.Since(started).Seconds())
	}

	return StatusSnapshot{
		Version:       d.version,
		Running:       st.Running,
		Mode:          st.Mode,
		Modes:         st.Modes,
		ProxyMode:     cfg.ProxyMode,
		TProxyEnabled: tproxyOn,
		DNSEnabled:    dnsOn,
		FakeIPEnabled: cfg.UseFakeIP(),
		SubURL:        cfg.SubURL,
		NodeCount:     meta.NodeCount,
		SubUpdatedAt:  meta.SubUpdatedAt,
		LastSubError:  meta.LastSubError,
		RSSMB:         readSelfRSSMB(),
		GoHeapAllocMB: float64(ms.HeapAlloc) / (1024 * 1024),
		Goroutines:    runtime.NumGoroutine(),
		UptimeSeconds: uptime,
		LastCoreError: st.LastError,
		MixedPort:     cfg.MixedPort,
		TProxyPort:    cfg.TProxyPort,
		DNSPort:       cfg.DNSPort,
		LanIface:      cfg.LanIface,
	}
}

// Activity 返回实时流量速率与活跃连接摘要。
func (d *Daemon) Activity() core.ActivitySnapshot {
	return d.mgr.Activity()
}

// SetMode 切换分流模式并持久化到配置文件。
func (d *Daemon) SetMode(mode string) error {
	m := strings.ToLower(strings.TrimSpace(mode))
	if err := d.mgr.SetMode(m); err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg.Mode = m
	cfgCopy := d.cfg
	d.mu.Unlock()
	if d.cfgPath != "" {
		if err := SaveConfig(d.cfgPath, cfgCopy); err != nil {
			d.logger.Warn("persist mode failed", "err", err)
		}
	}
	return nil
}

// Policies 返回所有策略组及测速延迟缓存。
func (d *Daemon) Policies() ([]core.PolicyGroupInfo, error) {
	return d.mgr.PolicyGroups()
}

// SelectOutbound 切换指定策略组的当前出站节点。
func (d *Daemon) SelectOutbound(group, outbound string) error {
	return d.mgr.SelectOutbound(group, outbound)
}

// URLTestGroup 对指定策略组执行延迟测速。
func (d *Daemon) URLTestGroup(ctx context.Context, group, testURL string) (map[string]uint16, error) {
	u := strings.TrimSpace(testURL)
	if u == "" {
		u = defaultTestURL
	}
	return d.mgr.URLTestGroup(ctx, group, u)
}

// SetTProxyEnabled 运行时动态启停透明代理与 DNS 接管，便于排查或临时回退直连。
func (d *Daemon) SetTProxyEnabled(ctx context.Context, enabled bool) error {
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()

	if enabled {
		if err := d.waitCoreHealthy(ctx); err != nil {
			return fmt.Errorf("core unhealthy: %w", err)
		}
		if err := applyTransparentProxy(ctx, cfg); err != nil {
			return err
		}
		if err := ApplyDNSRedirect(ctx, cfg.DNSPort); err != nil {
			_ = cleanupTransparentProxy(context.Background(), cfg.ProxyMode)
			return err
		}
		d.mu.Lock()
		d.tproxyActive = true
		d.dnsActive = true
		d.cfg.TProxyEnabled = true
		d.cfg.DNSRedirectEnabled = true
		cfgCopy := d.cfg
		d.mu.Unlock()
		if d.cfgPath != "" {
			_ = SaveConfig(d.cfgPath, cfgCopy)
		}
		return nil
	}

	_ = CleanupDNSRedirect(ctx)
	_ = cleanupTransparentProxy(ctx, cfg.ProxyMode)
	d.mu.Lock()
	d.tproxyActive = false
	d.dnsActive = false
	d.cfg.TProxyEnabled = false
	d.cfg.DNSRedirectEnabled = false
	cfgCopy := d.cfg
	d.mu.Unlock()
	if d.cfgPath != "" {
		_ = SaveConfig(d.cfgPath, cfgCopy)
	}
	return nil
}

// UpdateSubscription 拉取最新订阅并先完成合成与校验，只有通过校验才原子热重载 Core。
func (d *Daemon) UpdateSubscription(ctx context.Context) error {
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()

	rawSub, err := d.fetchSubscription(ctx, cfg.SubURL, cfg.MixedPort)
	if err != nil {
		d.recordSubError(err.Error())
		return err
	}
	nodeCount, err := countProxyNodes(rawSub)
	if err != nil {
		d.recordSubError(err.Error())
		return err
	}
	synthCfg, err := SynthesizeConfig(rawSub, cfg)
	if err != nil {
		d.recordSubError(err.Error())
		return err
	}
	if err := d.mgr.Validate(ctx, synthCfg); err != nil {
		d.recordSubError(err.Error())
		return fmt.Errorf("validate updated subscription: %w", err)
	}

	if err := atomicWriteFile(filepath.Join(cfg.DataDir, appliedSubFileName), rawSub, 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(cfg.DataDir, appliedCfgFileName), synthCfg, 0o600); err != nil {
		return err
	}

	if err := d.mgr.Reload(ctx, "router", synthCfg); err != nil {
		d.recordSubError(err.Error())
		return fmt.Errorf("reload core with new subscription: %w", err)
	}

	d.mu.Lock()
	d.meta = routerMeta{
		NodeCount:    nodeCount,
		SubUpdatedAt: time.Now(),
		LastSubError: "",
	}
	metaCopy := d.meta
	d.mu.Unlock()
	d.saveMeta(metaCopy)
	d.logger.Info("subscription updated", "nodes", nodeCount)
	return nil
}

func (d *Daemon) autoUpdateLoop(ctx context.Context) {
	interval := time.Duration(d.cfg.SubUpdateIntervalHours) * time.Hour
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			updCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			if err := d.UpdateSubscription(updCtx); err != nil {
				d.logger.Warn("auto update subscription failed", "err", err)
			}
			cancel()
		}
	}
}

func (d *Daemon) loadOrFetchSubscription(ctx context.Context) ([]byte, error) {
	rawPath := filepath.Join(d.cfg.DataDir, appliedSubFileName)
	rawSub, err := d.fetchSubscription(ctx, d.cfg.SubURL, 0)
	if err == nil {
		if nodes, nErr := countProxyNodes(rawSub); nErr == nil {
			_ = atomicWriteFile(rawPath, rawSub, 0o600)
			d.mu.Lock()
			d.meta = routerMeta{
				NodeCount:    nodes,
				SubUpdatedAt: time.Now(),
			}
			metaCopy := d.meta
			d.mu.Unlock()
			d.saveMeta(metaCopy)
			return rawSub, nil
		}
	}
	d.logger.Warn("initial subscription fetch failed, trying cached file", "err", err)
	cached, cErr := os.ReadFile(rawPath)
	if cErr != nil {
		return nil, fmt.Errorf("fetch subscription (%w) and no cached file (%v)", err, cErr)
	}
	if nodes, nErr := countProxyNodes(cached); nErr == nil {
		d.mu.Lock()
		d.meta.NodeCount = nodes
		d.meta.LastSubError = err.Error()
		d.mu.Unlock()
	}
	return cached, nil
}

func (d *Daemon) fetchSubscription(ctx context.Context, subURL string, fallbackProxyPort int) ([]byte, error) {
	resp, err := d.fetcher.FetchWithOptions(ctx, subscription.FetchOptions{
		URL:       subURL,
		UserAgent: subscription.UserAgentSingBox,
	})
	if err == nil {
		return resp.Body, nil
	}
	if fallbackProxyPort <= 0 {
		return nil, err
	}
	// 直连拉取失败时尝试经由本机运行中的 MixedPort 回退一次。
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", fallbackProxyPort)
	resp2, err2 := d.fetcher.FetchWithOptions(ctx, subscription.FetchOptions{
		URL:       subURL,
		ProxyURL:  proxyURL,
		UserAgent: subscription.UserAgentSingBox,
	})
	if err2 != nil {
		return nil, fmt.Errorf("direct (%w) and proxy (%v)", err, err2)
	}
	return resp2.Body, nil
}

func (d *Daemon) waitCoreHealthy(ctx context.Context) error {
	deadline := time.Now().Add(healthCheckTimeout)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", d.cfg.MixedPort)
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", d.cfg.DNSPort)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		conn, err := net.DialTimeout("tcp", mixedAddr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			if err := probeLocalDNS(dnsAddr); err == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("timeout waiting for mixed (%s) and dns (%s)", mixedAddr, dnsAddr)
}

func probeLocalDNS(addr string) error {
	conn, err := net.DialTimeout("udp", addr, 500*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
	// 发送最小标准 DNS 查询（localhost. A）仅确认 sing-box dns-in 正在应答。
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return fmt.Errorf("dns probe read failed: n=%d err=%w", n, err)
	}
	return nil
}

func countProxyNodes(raw []byte) (int, error) {
	var doc struct {
		Outbounds []struct {
			Type string `json:"type"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("parse subscription json: %w", err)
	}
	count := 0
	for _, o := range doc.Outbounds {
		switch o.Type {
		case "selector", "urltest", "direct", "block", "dns", "":
		default:
			count++
		}
	}
	if count == 0 {
		return 0, fmt.Errorf("subscription contains no usable proxy nodes: %w", ErrInvalidConfig)
	}
	return count, nil
}

func (d *Daemon) recordSubError(msg string) {
	d.mu.Lock()
	d.meta.LastSubError = msg
	metaCopy := d.meta
	d.mu.Unlock()
	d.saveMeta(metaCopy)
}

func (d *Daemon) loadMeta() {
	raw, err := os.ReadFile(filepath.Join(d.cfg.DataDir, metaFileName))
	if err != nil {
		return
	}
	var m routerMeta
	if json.Unmarshal(raw, &m) == nil {
		d.meta = m
	}
}

func (d *Daemon) saveMeta(m routerMeta) {
	data, err := json.Marshal(m)
	if err != nil {
		return
	}
	_ = atomicWriteFile(filepath.Join(d.cfg.DataDir, metaFileName), data, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create dir for %s: %w", path, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("write temp file %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename temp file %s: %w", path, err)
	}
	return nil
}

func applyTransparentProxy(ctx context.Context, cfg Config) error {
	if cfg.ProxyMode == ProxyModeRedirect {
		return ApplyRedirect(ctx, cfg.LanIface, cfg.BridgeInIface, cfg.TProxyPort, cfg.DNSPort, cfg.HijackDNS)
	}
	return ApplyTProxy(ctx, cfg.LanIface, cfg.TProxyPort, cfg.TProxyAllUDP)
}

func cleanupTransparentProxy(ctx context.Context, proxyMode string) error {
	if proxyMode == ProxyModeRedirect {
		return CleanupRedirect(ctx)
	}
	return CleanupTProxy(ctx)
}

func readSelfRSSMB() float64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		var kb float64
		if _, err := fmt.Sscanf(fields[1], "%f", &kb); err == nil {
			return kb / 1024.0
		}
	}
	return 0
}
