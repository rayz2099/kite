package mitm

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	// DefaultMaxBodyBytes 默认单条请求/响应体抓包上限为 1 MiB。
	DefaultMaxBodyBytes = 1 << 20
	configFileName      = "mitm.json"
)

var (
	// ErrInvalidConfig 表示 MITM 配置或数据目录不合法。
	ErrInvalidConfig = errors.New("mitm: invalid config")
	// ErrScopeExists 表示存在同 ID 的抓包范围条目。
	ErrScopeExists = errors.New("mitm: scope already exists")
	// ErrScopeNotFound 表示目标抓包范围条目不存在。
	ErrScopeNotFound = errors.New("mitm: scope not found")
	// ErrCaptureNotFound 表示指定 ID 的抓包记录已被覆盖或不存在。
	ErrCaptureNotFound = errors.New("mitm: capture entry not found")
	// ErrRewriteExists 表示存在同 ID 的 HTTP 重写规则。
	ErrRewriteExists = errors.New("mitm: rewrite rule already exists")
	// ErrRewriteNotFound 表示目标 HTTP 重写规则不存在。
	ErrRewriteNotFound = errors.New("mitm: rewrite rule not found")
)

// Scope 定义单条 HTTPS/HTTP 解密白名单规则（域名、进程名、PID、客户端 IP 多维度任意组合）。
type Scope struct {
	ID           string   `json:"id"`
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	ProcessName  []string `json:"process_name,omitempty"`
	ProcessID    []uint32 `json:"process_id,omitempty"`
	ClientIP     []string `json:"client_ip,omitempty"`
}

// Config 描述持久化在 <dataDir>/mitm.json 的抓包开关、范围表、场景分组与 HTTP 重写规则。
type Config struct {
	Enabled       bool          `json:"enabled"`
	MaxBodyBytes  int           `json:"max_body_bytes,omitempty"`
	SkipMediaBody *bool         `json:"skip_media_body,omitempty"`
	Scopes        []Scope       `json:"scopes"`
	Groups        []Group       `json:"groups,omitempty"`
	Rewrites      []RewriteRule `json:"rewrites,omitempty"`
}

// ShouldSkipMediaBody 返回当前是否跳过媒体/二进制响应体缓冲，缺省默认开启以保障图片加载速度。
func (c Config) ShouldSkipMediaBody() bool {
	if c.SkipMediaBody == nil {
		return true
	}
	return *c.SkipMediaBody
}

// DefaultConfig 返回安全的默认 MITM 配置（默认关闭，最大 1 MiB 截断采样，默认跳过媒体 Body 缓冲）。
func DefaultConfig() Config {
	skipMedia := true
	return Config{
		Enabled:       false,
		MaxBodyBytes:  DefaultMaxBodyBytes,
		SkipMediaBody: &skipMedia,
		Scopes:        []Scope{},
		Groups:        []Group{},
		Rewrites:      []RewriteRule{},
	}
}

// Normalize 规整配置默认值并保证切片非 nil。
func (c Config) Normalize() Config {
	out := c
	if out.MaxBodyBytes <= 0 {
		out.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if out.SkipMediaBody == nil {
		skipMedia := true
		out.SkipMediaBody = &skipMedia
	}
	if out.Scopes == nil {
		out.Scopes = []Scope{}
	} else {
		copied := make([]Scope, len(out.Scopes))
		for i, s := range out.Scopes {
			copied[i] = normalizeScope(s)
		}
		out.Scopes = copied
	}
	if out.Groups == nil {
		out.Groups = []Group{}
	} else {
		copied := make([]Group, len(out.Groups))
		for i, g := range out.Groups {
			copied[i] = normalizeGroup(g)
		}
		out.Groups = copied
	}
	if out.Rewrites == nil {
		out.Rewrites = []RewriteRule{}
	} else {
		copied := make([]RewriteRule, len(out.Rewrites))
		for i, r := range out.Rewrites {
			copied[i] = normalizeRewriteRule(r)
		}
		out.Rewrites = copied
	}
	return out
}

func normalizeScope(s Scope) Scope {
	return Scope{
		ID:           strings.TrimSpace(s.ID),
		Domain:       trimSlice(s.Domain),
		DomainSuffix: trimSlice(s.DomainSuffix),
		ProcessName:  trimSlice(s.ProcessName),
		ProcessID:    append([]uint32(nil), s.ProcessID...),
		ClientIP:     trimSlice(s.ClientIP),
	}
}

func trimSlice(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, 0, len(src))
	for _, item := range src {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Validate 严格校验 Scope 唯一性、通配符禁令、正则表达式与 ClientIP 格式。
func (c Config) Validate() error {
	if c.MaxBodyBytes < 0 {
		return fmt.Errorf("max_body_bytes must be non-negative: %w", ErrInvalidConfig)
	}
	seen := make(map[string]struct{}, len(c.Scopes))
	for _, s := range c.Scopes {
		if err := ValidateScope(s); err != nil {
			return err
		}
		if strings.HasPrefix(s.ID, "group:") {
			return fmt.Errorf("scope id %q uses reserved prefix group:: %w", s.ID, ErrInvalidConfig)
		}
		if _, exists := seen[s.ID]; exists {
			return fmt.Errorf("duplicate scope id %q: %w", s.ID, ErrScopeExists)
		}
		seen[s.ID] = struct{}{}
	}
	seenGroups := make(map[string]struct{}, len(c.Groups))
	for _, g := range c.Groups {
		if err := ValidateGroup(g); err != nil {
			return err
		}
		if _, exists := seenGroups[g.ID]; exists {
			return fmt.Errorf("duplicate group id %q: %w", g.ID, ErrGroupExists)
		}
		seenGroups[g.ID] = struct{}{}
	}
	seenRewrites := make(map[string]struct{}, len(c.Rewrites))
	for _, r := range c.Rewrites {
		if err := ValidateRewriteRule(r); err != nil {
			return err
		}
		if r.GroupID != "" {
			if _, ok := seenGroups[r.GroupID]; !ok {
				return fmt.Errorf("rewrite %q references unknown group %q: %w", r.ID, r.GroupID, ErrGroupNotFound)
			}
		}
		if _, exists := seenRewrites[r.ID]; exists {
			return fmt.Errorf("duplicate rewrite id %q: %w", r.ID, ErrRewriteExists)
		}
		seenRewrites[r.ID] = struct{}{}
	}
	return nil
}

// ValidateScope 校验单条 Scope：必须含 ID 与至少一种匹配条件，并禁止全站或全网段通配符。
func ValidateScope(s Scope) error {
	norm := normalizeScope(s)
	if norm.ID == "" {
		return fmt.Errorf("scope id is required: %w", ErrInvalidConfig)
	}
	if len(norm.Domain) == 0 &&
		len(norm.DomainSuffix) == 0 &&
		len(norm.ProcessName) == 0 &&
		len(norm.ProcessID) == 0 &&
		len(norm.ClientIP) == 0 {
		return fmt.Errorf("scope %q requires at least one matcher: %w", norm.ID, ErrInvalidConfig)
	}
	for _, d := range norm.Domain {
		if isWildcardHost(d) {
			return fmt.Errorf("global wildcard domain %q is forbidden: %w", d, ErrInvalidConfig)
		}
	}
	for _, d := range norm.DomainSuffix {
		if isWildcardHost(d) {
			return fmt.Errorf("global wildcard domain_suffix %q is forbidden: %w", d, ErrInvalidConfig)
		}
	}
	for _, pattern := range norm.ProcessName {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid process_name regex %q: %w", pattern, err)
		}
	}
	for _, pid := range norm.ProcessID {
		if pid == 0 {
			return fmt.Errorf("process_id 0 is invalid: %w", ErrInvalidConfig)
		}
	}
	for _, rawIP := range norm.ClientIP {
		if strings.Contains(rawIP, "/") {
			pfx, err := netip.ParsePrefix(rawIP)
			if err != nil {
				return fmt.Errorf("invalid client_ip prefix %q: %w", rawIP, err)
			}
			if pfx.Bits() == 0 {
				return fmt.Errorf("global wildcard client_ip %q is forbidden: %w", rawIP, ErrInvalidConfig)
			}
			continue
		}
		if _, err := netip.ParseAddr(rawIP); err != nil {
			return fmt.Errorf("invalid client_ip %q: %w", rawIP, err)
		}
	}
	return nil
}

func isWildcardHost(host string) bool {
	cleaned := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return cleaned == "*" || cleaned == "*.*"
}

// Store 线程安全地持久化管理 <dataDir>/mitm.json，成为重启或订阅热重载后的单一真源。
type Store struct {
	mu   sync.Mutex
	path string
}

// NewStore 初始化指向 <dataDir>/mitm.json 的持久化存储。
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, fmt.Errorf("empty mitm data directory: %w", ErrInvalidConfig)
	}
	if err := os.MkdirAll(trimmed, 0o755); err != nil {
		return nil, fmt.Errorf("create mitm data dir: %w", err)
	}
	return &Store{path: filepath.Join(trimmed, configFileName)}, nil
}

// Load 读取已持久化的 MITM 配置；文件不存在时返回 DefaultConfig。
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() (Config, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("read mitm config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode mitm config: %w", err)
	}
	return cfg.Normalize(), nil
}

// Save 校验并原子落盘 MITM 配置。
func (s *Store) Save(cfg Config) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(cfg)
}

func (s *Store) saveLocked(cfg Config) (Config, error) {
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return Config{}, err
	}
	raw, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return Config{}, fmt.Errorf("encode mitm config: %w", err)
	}
	raw = append(raw, '\n')
	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return Config{}, fmt.Errorf("write temp mitm config: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return Config{}, fmt.Errorf("replace mitm config: %w", err)
	}
	return norm, nil
}

// SetSkipMediaBody 更新是否跳过静态媒体 Body 缓冲并落盘。
func (s *Store) SetSkipMediaBody(skip bool) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	cfg.SkipMediaBody = &skip
	return s.saveLocked(cfg)
}

// AddGroup 校验并追加新的 MITM 场景分组。
func (s *Store) AddGroup(group Group) (Config, error) {
	norm := normalizeGroup(group)
	if err := ValidateGroup(norm); err != nil {
		return Config{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	for _, item := range cfg.Groups {
		if item.ID == norm.ID {
			return Config{}, fmt.Errorf("group %q: %w", norm.ID, ErrGroupExists)
		}
	}
	cfg.Groups = append(cfg.Groups, norm)
	return s.saveLocked(cfg)
}

// UpdateGroup 校验并覆盖更新同 ID 的 MITM 场景分组。
func (s *Store) UpdateGroup(group Group) (Config, error) {
	norm := normalizeGroup(group)
	if err := ValidateGroup(norm); err != nil {
		return Config{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	for i, item := range cfg.Groups {
		if item.ID == norm.ID {
			cfg.Groups[i] = norm
			return s.saveLocked(cfg)
		}
	}
	return Config{}, fmt.Errorf("group %q: %w", norm.ID, ErrGroupNotFound)
}

// RemoveGroup 按 ID 删除指定分组，并将其下子规则归入默认未分组；
// 若分组删除前为停用态，同步关闭其子规则以防止删除后意外恢复转发。
func (s *Store) RemoveGroup(id string) (Config, error) {
	trimmed := strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	next := make([]Group, 0, len(cfg.Groups))
	found := false
	wasEnabled := false
	for _, item := range cfg.Groups {
		if item.ID == trimmed {
			found = true
			wasEnabled = item.Enabled
			continue
		}
		next = append(next, item)
	}
	if !found {
		return Config{}, fmt.Errorf("group %q: %w", trimmed, ErrGroupNotFound)
	}
	cfg.Groups = next
	for i := range cfg.Rewrites {
		if cfg.Rewrites[i].GroupID == trimmed {
			cfg.Rewrites[i].GroupID = ""
			if !wasEnabled {
				cfg.Rewrites[i].Enabled = false
			}
		}
	}
	return s.saveLocked(cfg)
}

// ToggleGroup 切换指定分组的启用状态并返回更新后配置及分组快照。
func (s *Store) ToggleGroup(id string, enabled bool) (Config, Group, error) {
	trimmed := strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, Group{}, err
	}
	for i, item := range cfg.Groups {
		if item.ID == trimmed {
			cfg.Groups[i].Enabled = enabled
			saved, err := s.saveLocked(cfg)
			if err != nil {
				return Config{}, Group{}, err
			}
			return saved, saved.Groups[i], nil
		}
	}
	return Config{}, Group{}, fmt.Errorf("group %q: %w", trimmed, ErrGroupNotFound)
}

// SetEnabled 更新持久化开关并返回保存后的最新配置。
func (s *Store) SetEnabled(enabled bool) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	cfg.Enabled = enabled
	return s.saveLocked(cfg)
}

// AddScope 校验并追加新的 MITM Scope。
func (s *Store) AddScope(scope Scope) (Config, error) {
	norm := normalizeScope(scope)
	if err := ValidateScope(norm); err != nil {
		return Config{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	for _, item := range cfg.Scopes {
		if item.ID == norm.ID {
			return Config{}, fmt.Errorf("scope %q: %w", norm.ID, ErrScopeExists)
		}
	}
	cfg.Scopes = append(cfg.Scopes, norm)
	return s.saveLocked(cfg)
}

// RemoveScope 按 ID 删除指定的 MITM Scope。
func (s *Store) RemoveScope(id string) (Config, error) {
	trimmed := strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	next := make([]Scope, 0, len(cfg.Scopes))
	found := false
	for _, item := range cfg.Scopes {
		if item.ID == trimmed {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		return Config{}, fmt.Errorf("scope %q: %w", trimmed, ErrScopeNotFound)
	}
	cfg.Scopes = next
	return s.saveLocked(cfg)
}

// AddRewrite 校验并追加一条新的 HTTP 重写规则。
func (s *Store) AddRewrite(rule RewriteRule) (Config, error) {
	norm := normalizeRewriteRule(rule)
	if err := ValidateRewriteRule(norm); err != nil {
		return Config{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	for _, item := range cfg.Rewrites {
		if item.ID == norm.ID {
			return Config{}, fmt.Errorf("rewrite %q: %w", norm.ID, ErrRewriteExists)
		}
	}
	cfg.Rewrites = append(cfg.Rewrites, norm)
	return s.saveLocked(cfg)
}

// UpdateRewrite 校验并覆盖更新同 ID 的 HTTP 重写规则。
func (s *Store) UpdateRewrite(rule RewriteRule) (Config, error) {
	norm := normalizeRewriteRule(rule)
	if err := ValidateRewriteRule(norm); err != nil {
		return Config{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	for i, item := range cfg.Rewrites {
		if item.ID == norm.ID {
			cfg.Rewrites[i] = norm
			return s.saveLocked(cfg)
		}
	}
	return Config{}, fmt.Errorf("rewrite %q: %w", norm.ID, ErrRewriteNotFound)
}

// RemoveRewrite 按 ID 删除指定的 HTTP 重写规则。
func (s *Store) RemoveRewrite(id string) (Config, error) {
	trimmed := strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	next := make([]RewriteRule, 0, len(cfg.Rewrites))
	found := false
	for _, item := range cfg.Rewrites {
		if item.ID == trimmed {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		return Config{}, fmt.Errorf("rewrite %q: %w", trimmed, ErrRewriteNotFound)
	}
	cfg.Rewrites = next
	return s.saveLocked(cfg)
}

// ToggleRewrite 切换指定 ID 的重写规则启用状态并返回更新后配置及规则快照。
func (s *Store) ToggleRewrite(id string, enabled bool) (Config, RewriteRule, error) {
	trimmed := strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, RewriteRule{}, err
	}
	for i, item := range cfg.Rewrites {
		if item.ID == trimmed {
			cfg.Rewrites[i].Enabled = enabled
			saved, err := s.saveLocked(cfg)
			if err != nil {
				return Config{}, RewriteRule{}, err
			}
			return saved, saved.Rewrites[i], nil
		}
	}
	return Config{}, RewriteRule{}, fmt.Errorf("rewrite %q: %w", trimmed, ErrRewriteNotFound)
}
