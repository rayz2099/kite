package ruleset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Manager 负责管理内置与自定义 sing-box 规则集的配置持久化、原子缓存同步、配置片段生成与后台定时调度。
type Manager struct {
	dataDir    string
	cacheDir   string
	configPath string
	metaPath   string
	fetcher    Fetcher
	logger     *slog.Logger

	mu           sync.RWMutex
	cfg          Config
	updatedAt    map[string]time.Time
	tickOverride time.Duration

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	wg          sync.WaitGroup
}

// NewManager 初始化规则集管理器，加载已有配置与同步元数据，并在首次启动时使用默认配置。
func NewManager(dataDir string, fetcher Fetcher, logger *slog.Logger) (*Manager, error) {
	trimmedDir := strings.TrimSpace(dataDir)
	if trimmedDir == "" {
		return nil, ErrInvalidDataDir
	}
	absDir, err := filepath.Abs(trimmedDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data dir: %w", err)
	}
	cacheDir := filepath.Join(absDir, cacheDirName)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create ruleset cache dir: %w", err)
	}

	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	mgr := &Manager{
		dataDir:    absDir,
		cacheDir:   cacheDir,
		configPath: filepath.Join(absDir, configFileName),
		metaPath:   filepath.Join(cacheDir, metaFileName),
		fetcher:    fetcher,
		logger:     logger,
		cfg:        DefaultConfig(),
		updatedAt:  make(map[string]time.Time),
	}

	if err := mgr.loadConfig(); err != nil {
		return nil, err
	}
	if err := mgr.loadMetadata(); err != nil {
		return nil, err
	}
	return mgr, nil
}

// Config 返回当前规则集配置的深拷贝。
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfig(m.cfg)
}

// SaveConfig 校验并原子持久化整份规则集配置。
func (m *Manager) SaveConfig(cfg Config) error {
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := writeJSONAtomic(m.configPath, normalized); err != nil {
		return fmt.Errorf("save ruleset config: %w", err)
	}
	m.cfg = normalized
	return nil
}

// AddCustom 校验并新增一条自定义规则集记录，落盘成功后更新内存状态。
func (m *Manager) AddCustom(cs CustomRuleSet) error {
	clean, err := normalizeCustom(cs)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, existing := range m.cfg.Custom {
		if existing.Tag == clean.Tag {
			return fmt.Errorf("add custom ruleset %q: %w", clean.Tag, ErrAlreadyExists)
		}
	}

	next := cloneConfig(m.cfg)
	next.Custom = append(next.Custom, clean)
	if err := writeJSONAtomic(m.configPath, next); err != nil {
		return fmt.Errorf("persist custom ruleset %q: %w", clean.Tag, err)
	}
	m.cfg = next
	return nil
}

// DeleteCustom 删除指定 Tag 的自定义规则集，并清理其本地缓存文件与同步时间戳。
func (m *Manager) DeleteCustom(tag string) error {
	if isBuiltinTag(tag) {
		return fmt.Errorf("delete ruleset %q: %w", tag, ErrBuiltinTagReserved)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	idx := slices.IndexFunc(m.cfg.Custom, func(item CustomRuleSet) bool {
		return item.Tag == tag
	})
	if idx < 0 {
		return fmt.Errorf("delete ruleset %q: %w", tag, ErrNotFound)
	}

	removed := m.cfg.Custom[idx]
	next := cloneConfig(m.cfg)
	next.Custom = slices.Delete(next.Custom, idx, idx+1)
	if err := writeJSONAtomic(m.configPath, next); err != nil {
		return fmt.Errorf("persist ruleset deletion %q: %w", tag, err)
	}
	m.cfg = next

	if removed.SourceKind == SourceKindURL {
		cachePath := filepath.Join(m.cacheDir, customCacheFileName(removed))
		if err := os.Remove(cachePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove cached ruleset %q: %w", tag, err)
		}
	}

	if _, ok := m.updatedAt[tag]; ok {
		delete(m.updatedAt, tag)
		meta := cacheMetadata{UpdatedAt: maps.Clone(m.updatedAt)}
		if err := writeJSONAtomic(m.metaPath, meta); err != nil {
			return fmt.Errorf("persist metadata after deleting %q: %w", tag, err)
		}
	}
	return nil
}

// ListStatus 返回所有内置与自定义规则集的当前缓存状态与元数据。
func (m *Manager) ListStatus() []ItemStatus {
	m.mu.RLock()
	cfg := cloneConfig(m.cfg)
	timestamps := maps.Clone(m.updatedAt)
	m.mu.RUnlock()

	builtins := BuiltinRuleSets()
	statuses := make([]ItemStatus, 0, len(builtins)+len(cfg.Custom))
	baseURL := strings.TrimRight(cfg.UpstreamBaseURL, "/")

	for _, spec := range builtins {
		localPath := filepath.Join(m.cacheDir, spec.File)
		size, modTime, cached := statNonEmptyFile(localPath)
		updated := timestamps[spec.Tag]
		if updated.IsZero() && cached {
			updated = modTime
		}
		statuses = append(statuses, ItemStatus{
			Tag:        spec.Tag,
			Name:       spec.Name,
			Builtin:    true,
			Format:     spec.Format,
			Action:     spec.Action,
			Enabled:    true,
			Cached:     cached,
			LocalPath:  localPath,
			SizeBytes:  size,
			UpdatedAt:  updated,
			URL:        baseURL + "/" + spec.File,
			SourceKind: SourceKindURL,
		})
	}

	for _, cs := range cfg.Custom {
		localPath := m.customLocalPath(cs)
		size, modTime, cached := statNonEmptyFile(localPath)
		updated := timestamps[cs.Tag]
		if updated.IsZero() && cached {
			updated = modTime
		}
		remoteURL := ""
		if cs.SourceKind == SourceKindURL {
			remoteURL = cs.Source
		}
		statuses = append(statuses, ItemStatus{
			Tag:        cs.Tag,
			Name:       cs.Name,
			Builtin:    false,
			Format:     cs.Format,
			Action:     cs.Action,
			Enabled:    cs.Enabled,
			Cached:     cached,
			LocalPath:  localPath,
			SizeBytes:  size,
			UpdatedAt:  updated,
			URL:        remoteURL,
			SourceKind: cs.SourceKind,
		})
	}
	return statuses
}

// syncTarget 封装单次同步所需的目标路径与远端地址。
type syncTarget struct {
	tag       string
	url       string
	localPath string
}

// SyncAll 并发或顺序下载所有已启用的内置规则集与远程自定义规则集并原子落盘。
// 全部目标失败时显式返回 ErrAllSyncFailed；部分成功时返回逐项明细且不丢弃成功项。
func (m *Manager) SyncAll(ctx context.Context, proxyURL string) (SyncResult, error) {
	if m.fetcher == nil {
		return SyncResult{}, ErrNilFetcher
	}

	cfg := m.Config()
	targets := m.buildSyncTargets(cfg)
	result := SyncResult{
		Items:    make([]SyncItemResult, 0, len(targets)),
		SyncedAt: time.Now().UTC(),
	}

	updatedBatch := make(map[string]time.Time, len(targets))
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			result.Items = append(result.Items, SyncItemResult{
				Tag:     target.tag,
				Success: false,
				Error:   err.Error(),
			})
			result.Failed++
			continue
		}

		itemRes := m.syncOne(ctx, target, proxyURL)
		result.Items = append(result.Items, itemRes)
		if itemRes.Success {
			result.Succeeded++
			updatedBatch[target.tag] = itemRes.UpdatedAt
		} else {
			result.Failed++
		}
	}

	if len(updatedBatch) > 0 {
		if err := m.recordTimestamps(updatedBatch); err != nil {
			return result, fmt.Errorf("record sync timestamps: %w", err)
		}
	}

	if len(targets) > 0 && result.Succeeded == 0 {
		return result, fmt.Errorf("sync rulesets (%d failed): %w", result.Failed, ErrAllSyncFailed)
	}
	return result, nil
}

// SingBoxRuleSets 生成 sing-box 1.14+ route.rule_set 配置片段。
// 本地已有有效缓存或本身为本地文件时输出 type=local；仅当远端规则集尚未缓存时输出 type=remote，
// 并依据 Config.UseProxy 决定 remote 条目的 download_detour（proxy-out 或 direct-out）。
func (m *Manager) SingBoxRuleSets(neededBuiltinTags []string) []map[string]any {
	cfg := m.Config()
	baseURL := strings.TrimRight(cfg.UpstreamBaseURL, "/")
	detour := downloadDetour(cfg.UseProxy)

	entries := make([]map[string]any, 0, len(neededBuiltinTags)+len(cfg.Custom))
	seen := make(map[string]struct{}, len(neededBuiltinTags)+len(cfg.Custom))

	for _, tag := range neededBuiltinTags {
		if _, dup := seen[tag]; dup {
			continue
		}
		spec, ok := findBuiltinSpec(tag)
		if !ok {
			continue
		}
		seen[tag] = struct{}{}

		localPath := filepath.Join(m.cacheDir, spec.File)
		remoteURL := baseURL + "/" + spec.File
		entry := buildSingBoxEntry(spec.Tag, spec.Format, SourceKindURL, localPath, remoteURL, detour)
		entries = append(entries, entry)
	}

	for _, cs := range cfg.Custom {
		if !cs.Enabled {
			continue
		}
		if _, dup := seen[cs.Tag]; dup {
			continue
		}
		seen[cs.Tag] = struct{}{}

		localPath := m.customLocalPath(cs)
		entry := buildSingBoxEntry(cs.Tag, cs.Format, cs.SourceKind, localPath, cs.Source, detour)
		entries = append(entries, entry)
	}
	return entries
}

// StartScheduler 启动可取消的后台定时同步协程，按配置的 SyncIntervalHours 周期刷新规则集。
// 调用 Close 或取消 ctx 均可干净停止后台协程。
func (m *Manager) StartScheduler(ctx context.Context, proxyURLFn func() string, onSynced func()) {
	m.schedMu.Lock()
	if m.schedCancel != nil {
		m.schedMu.Unlock()
		return
	}
	schedCtx, cancel := context.WithCancel(ctx)
	m.schedCancel = cancel
	m.wg.Add(1)
	m.schedMu.Unlock()

	go func() {
		defer m.wg.Done()
		m.runSchedulerLoop(schedCtx, proxyURLFn, onSynced)
	}()
}

// Close 停止后台定时同步协程并等待其完全退出。
func (m *Manager) Close() error {
	m.schedMu.Lock()
	cancel := m.schedCancel
	m.schedCancel = nil
	m.schedMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
	return nil
}

// runSchedulerLoop 在独立 goroutine 中等待定时器或上下文取消，每次触发时重新读取最新配置。
func (m *Manager) runSchedulerLoop(ctx context.Context, proxyURLFn func() string, onSynced func()) {
	interval := m.currentInterval()
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			cfg := m.Config()
			if cfg.AutoSync {
				proxyURL := ""
				if cfg.UseProxy && proxyURLFn != nil {
					proxyURL = strings.TrimSpace(proxyURLFn())
				}
				res, err := m.SyncAll(ctx, proxyURL)
				if err != nil {
					m.logger.Warn("scheduled ruleset sync failed", "error", err, "failed", res.Failed)
				} else if res.Succeeded > 0 && onSynced != nil {
					onSynced()
				}
			}
			nextInterval := m.currentInterval()
			timer.Reset(nextInterval)
		}
	}
}

// currentInterval 计算下一次后台同步的等待时长，测试可通过 tickOverride 注入短周期。
func (m *Manager) currentInterval() time.Duration {
	m.mu.RLock()
	override := m.tickOverride
	hours := m.cfg.SyncIntervalHours
	m.mu.RUnlock()

	if override > 0 {
		return override
	}
	return time.Duration(hours) * time.Hour
}

// buildSyncTargets 收集所有需要从远端拉取的内置规则集与已启用自定义 URL 规则集。
func (m *Manager) buildSyncTargets(cfg Config) []syncTarget {
	baseURL := strings.TrimRight(cfg.UpstreamBaseURL, "/")
	builtins := BuiltinRuleSets()
	targets := make([]syncTarget, 0, len(builtins)+len(cfg.Custom))

	for _, spec := range builtins {
		targets = append(targets, syncTarget{
			tag:       spec.Tag,
			url:       baseURL + "/" + spec.File,
			localPath: filepath.Join(m.cacheDir, spec.File),
		})
	}
	for _, cs := range cfg.Custom {
		if !cs.Enabled || cs.SourceKind != SourceKindURL {
			continue
		}
		targets = append(targets, syncTarget{
			tag:       cs.Tag,
			url:       cs.Source,
			localPath: filepath.Join(m.cacheDir, customCacheFileName(cs)),
		})
	}
	return targets
}

// syncOne 执行单条规则集的拉取、非空校验与原子写入。
func (m *Manager) syncOne(ctx context.Context, target syncTarget, proxyURL string) SyncItemResult {
	data, err := m.fetcher.FetchWithProxy(ctx, target.url, proxyURL)
	if err != nil {
		return SyncItemResult{
			Tag:     target.tag,
			Success: false,
			Error:   fmt.Errorf("fetch %s: %w", target.tag, err).Error(),
		}
	}
	if len(data) == 0 {
		return SyncItemResult{
			Tag:     target.tag,
			Success: false,
			Error:   fmt.Errorf("fetch %s: %w", target.tag, ErrEmptyPayload).Error(),
		}
	}
	if err := writeFileAtomic(target.localPath, data, 0o644); err != nil {
		return SyncItemResult{
			Tag:     target.tag,
			Success: false,
			Error:   fmt.Errorf("write %s: %w", target.tag, err).Error(),
		}
	}

	now := time.Now().UTC()
	return SyncItemResult{
		Tag:       target.tag,
		Success:   true,
		SizeBytes: int64(len(data)),
		UpdatedAt: now,
	}
}

// recordTimestamps 合并并原子持久化本次同步成功的时间戳记录。
func (m *Manager) recordTimestamps(batch map[string]time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	maps.Copy(m.updatedAt, batch)
	meta := cacheMetadata{UpdatedAt: maps.Clone(m.updatedAt)}
	return writeJSONAtomic(m.metaPath, meta)
}

// customLocalPath 解析自定义规则集的本地绝对路径（远程类型指向缓存目录，文件类型指向用户路径）。
func (m *Manager) customLocalPath(cs CustomRuleSet) string {
	if cs.SourceKind == SourceKindFile {
		absPath, err := filepath.Abs(cs.Source)
		if err == nil {
			return absPath
		}
		return cs.Source
	}
	return filepath.Join(m.cacheDir, customCacheFileName(cs))
}

// loadConfig 从磁盘加载 rulesets.json；文件不存在时保持默认配置，存在但损坏时显式报错。
func (m *Manager) loadConfig() error {
	raw, err := os.ReadFile(m.configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read ruleset config: %w", err)
	}

	var loaded Config
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("decode ruleset config: %w", err)
	}
	normalized, err := normalizeConfig(loaded)
	if err != nil {
		return fmt.Errorf("validate ruleset config: %w", err)
	}
	m.cfg = normalized
	return nil
}

// loadMetadata 从缓存目录加载上次同步时间戳元数据。
func (m *Manager) loadMetadata() error {
	raw, err := os.ReadFile(m.metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read ruleset metadata: %w", err)
	}

	var meta cacheMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("decode ruleset metadata: %w", err)
	}
	if meta.UpdatedAt != nil {
		m.updatedAt = meta.UpdatedAt
	}
	return nil
}

// downloadDetour 根据是否启用代理拉取选择 sing-box 远程规则集下载出站，避免无法直连上游时的启动死锁。
func downloadDetour(useProxy bool) string {
	if useProxy {
		return proxyDownloadDetour
	}
	return directDownloadDetour
}

// buildSingBoxEntry 按 sing-box 1.14+ 规范构造单条 route.rule_set 配置对象。
func buildSingBoxEntry(tag, format, sourceKind, localPath, remoteURL, detour string) map[string]any {
	if sourceKind == SourceKindFile {
		return map[string]any{
			"type":   "local",
			"tag":    tag,
			"format": format,
			"path":   localPath,
		}
	}

	if _, _, cached := statNonEmptyFile(localPath); cached {
		return map[string]any{
			"type":   "local",
			"tag":    tag,
			"format": format,
			"path":   localPath,
		}
	}

	return map[string]any{
		"type":            "remote",
		"tag":             tag,
		"format":          format,
		"url":             remoteURL,
		"download_detour": detour,
		"update_interval": defaultUpdateInterval,
	}
}
