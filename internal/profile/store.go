package profile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	subscriptionsFileName = "subscriptions.json"
	stateFileName         = "state.json"
	draftsDirName         = "drafts"
	appliedDirName        = "applied"

	// DefaultMode 为客户端默认出站路由模式。
	DefaultMode = "rule"
	// DefaultTheme 为客户端默认主题策略。
	DefaultTheme = "system"
	// DefaultLanguage 为客户端默认界面语言策略。
	DefaultLanguage = "system"
	// DefaultMixedPort 为混合代理入站（HTTP/SOCKS5）的默认监听端口。
	DefaultMixedPort = 1088
	// DefaultLogLevel 为默认日志级别。
	DefaultLogLevel = "error"
	// DefaultUpdateIntervalHours 为定时检查更新的默认间隔小时数。
	DefaultUpdateIntervalHours = 6
	// SourceKindURL 表示订阅源来自远程 HTTP(S) 地址。
	SourceKindURL = "url"
	// SourceKindFile 表示订阅源来自本机文件系统路径。
	SourceKindFile = "file"
)

var (
	// ErrNotFound 表示请求的订阅记录、草稿或生效配置不存在。
	ErrNotFound = errors.New("profile item not found")
	// ErrAlreadyExists 表示同 ID 的订阅记录已存在，避免覆盖已有配置。
	ErrAlreadyExists = errors.New("subscription already exists")
	// ErrInvalidID 表示 Profile/Subscription ID 包含非法路径字符或为空。
	ErrInvalidID = errors.New("invalid profile id")
	// ErrInvalidMode 表示 Outbound Mode 不在 Rule/Global/Direct 合法枚举范围内。
	ErrInvalidMode = errors.New("invalid outbound mode")
	// ErrInvalidTheme 表示主题设置不在 system/light/dark 合法枚举范围内。
	ErrInvalidTheme = errors.New("invalid theme")
	// ErrInvalidLanguage 表示语言设置不在 system/zh/en 合法枚举范围内。
	ErrInvalidLanguage = errors.New("invalid language")
	// ErrInvalidPort 表示本地混合代理监听端口不在 1..65535 合法范围内。
	ErrInvalidPort = errors.New("invalid mixed port")
	// ErrInvalidLogLevel 表示日志级别不在 error/info/debug 合法枚举范围内。
	ErrInvalidLogLevel = errors.New("invalid log level")
	// ErrInvalidVPNCIDR 表示 VPN 排除网段不是合法的 IP 或 CIDR 前缀。
	ErrInvalidVPNCIDR = errors.New("invalid vpn exclude cidr or ip")
	// ErrInvalidVPNDomain 表示企业内网域名后缀格式非法。
	ErrInvalidVPNDomain = errors.New("invalid vpn internal domain")
	// ErrInvalidUpdateInterval 表示定时检查更新间隔不在 1/6/12/24 小时合法范围内。
	ErrInvalidUpdateInterval = errors.New("invalid update check interval")
	// ErrInvalidStoreDir 表示持久化根目录未指定。
	ErrInvalidStoreDir = errors.New("invalid store data directory")
)

// Subscription 记录单个订阅源的持久化元数据，供 GUI 展示与增量刷新。
type Subscription struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	URL            string    `json:"url"`
	SourceKind     string    `json:"sourceKind"`
	Format         string    `json:"format"`
	UseProxy       bool      `json:"useProxy"`
	UseKiteRules   *bool     `json:"useKiteRules,omitempty"`
	ExcludePattern string    `json:"excludePattern,omitempty"`
	NodeCount      int       `json:"nodeCount"`
	UploadBytes    int64     `json:"uploadBytes,omitempty"`
	DownloadBytes  int64     `json:"downloadBytes,omitempty"`
	TotalBytes     int64     `json:"totalBytes,omitempty"`
	ExpireUnix     int64     `json:"expireUnix,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
	LastError      string    `json:"lastError,omitempty"`
}

// UsesKiteRules 返回该订阅是否由 Kite 接管分流规则与分流 DNS；未显式设置时非原生 sing-box 订阅默认启用。
func (s Subscription) UsesKiteRules() bool {
	if s.UseKiteRules != nil {
		return *s.UseKiteRules
	}
	return strings.ToLower(strings.TrimSpace(s.Format)) != "sing-box"
}

// SubscriptionUserInfo 描述机场响应头返回的流量配额与到期时间戳，供 Store 原子持久化更新。
type SubscriptionUserInfo struct {
	UploadBytes   int64
	DownloadBytes int64
	TotalBytes    int64
	ExpireUnix    int64
}

// SubscriptionConfigPatch 描述用户编辑订阅源时可修改的元数据字段。
type SubscriptionConfigPatch struct {
	Name           string
	URL            string
	SourceKind     string
	Format         string
	UseProxy       bool
	ExcludePattern string
}

// State 记录客户端持久化运行偏好，用于在重启后恢复激活配置、代理参数与外观设置。
type State struct {
	ActiveProfileID    string `json:"activeProfileId"`
	Theme              string `json:"theme"`
	Language           string `json:"language"`
	TUNEnabled         bool   `json:"tunEnabled"`
	SystemProxyEnabled bool   `json:"systemProxyEnabled"`
	AllowLAN           bool   `json:"allowLan"`
	MixedPort          int    `json:"mixedPort"`
	Mode               string `json:"mode"`
	AutoStartProxy      bool   `json:"autoStartProxy"`
	LogLevel            string   `json:"logLevel"`
	ShowTraySpeed       *bool    `json:"showTraySpeed,omitempty"`
	AutoCheckUpdate     *bool    `json:"autoCheckUpdate,omitempty"`
	UpdateIntervalHours int      `json:"updateIntervalHours"`
	VPNCompat           *bool    `json:"vpnCompat,omitempty"`
	VPNExcludeCIDRs     []string `json:"vpnExcludeCidrs,omitempty"`
	VPNInternalDomains  []string `json:"vpnInternalDomains,omitempty"`
	VPNBypassProcesses  []string `json:"vpnBypassProcesses,omitempty"`
}

// VPNCompatEnabled 返回 VPN 与内网兼容开关，未显式关闭时默认开启以开箱兼容企业 VPN。
func (st State) VPNCompatEnabled() bool {
	if st.VPNCompat == nil {
		return true
	}
	return *st.VPNCompat
}

// ShowTraySpeedEnabled 返回菜单栏网速显示开关，未配置时默认关闭以保持托盘简洁。
func (st State) ShowTraySpeedEnabled() bool {
	if st.ShowTraySpeed == nil {
		return false
	}
	return *st.ShowTraySpeed
}

// AutoCheckUpdateEnabled 返回定时检查更新开关，未配置时默认开启。
func (st State) AutoCheckUpdateEnabled() bool {
	if st.AutoCheckUpdate == nil {
		return true
	}
	return *st.AutoCheckUpdate
}

// Store 负责订阅列表、运行状态以及 Draft/Applied Profile 文件的原子化本地存储。
type Store struct {
	mu      sync.Mutex
	dataDir string
}

// NewStore 初始化本地配置存储目录结构，确保 drafts 与 applied 子目录就绪。
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, fmt.Errorf("init store: %w", ErrInvalidStoreDir)
	}

	dirs := []string{
		trimmed,
		filepath.Join(trimmed, draftsDirName),
		filepath.Join(trimmed, appliedDirName),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create store dir %s: %w", dir, err)
		}
	}

	return &Store{dataDir: trimmed}, nil
}

// DataDir 返回本地持久化根目录，供配置合成器将缓存文件路径重定向至用户可写目录。
func (s *Store) DataDir() string {
	return s.dataDir
}

// ListSubscriptions 读取所有已保存的订阅源列表，首次启动尚未落盘时返回空切片。
func (s *Store) ListSubscriptions() ([]Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.readSubscriptionsLocked()
}

// AddSubscription 持久化新增订阅源；当 ID 为空时生成随机十六进制标识，禁止重复 ID。
func (s *Store) AddSubscription(sub Subscription) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name := strings.TrimSpace(sub.Name)
	if name == "" {
		return Subscription{}, fmt.Errorf("add subscription: empty name: %w", ErrInvalidConfig)
	}
	sub.Name = name

	kind, err := normalizeSourceKind(sub.SourceKind, sub.URL)
	if err != nil {
		return Subscription{}, err
	}
	sub.SourceKind = kind

	if sub.ID == "" {
		id, err := generateID()
		if err != nil {
			return Subscription{}, fmt.Errorf("generate subscription id: %w", err)
		}
		sub.ID = id
	}
	if err := validateID(sub.ID); err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	for _, existing := range subs {
		if existing.ID == sub.ID {
			return Subscription{}, fmt.Errorf("add subscription %s: %w", sub.ID, ErrAlreadyExists)
		}
	}

	subs = append(subs, sub)
	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return sub, nil
}

// DeleteSubscription 删除订阅源及其关联的 Draft/Applied 文件，并在其为激活态时清理状态引用。
func (s *Store) DeleteSubscription(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return fmt.Errorf("delete subscription %s: %w", id, ErrNotFound)
	}

	subs = slices.Delete(subs, idx, idx+1)
	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return err
	}

	draftPath := s.draftPath(id)
	if err := removeIfExists(draftPath); err != nil {
		return fmt.Errorf("remove draft %s: %w", id, err)
	}
	appliedPath := s.appliedPath(id)
	if err := removeIfExists(appliedPath); err != nil {
		return fmt.Errorf("remove applied %s: %w", id, err)
	}

	st, err := s.readStateLocked()
	if err != nil {
		return err
	}
	if st.ActiveProfileID == id {
		st.ActiveProfileID = ""
		if err := s.writeStateLocked(st); err != nil {
			return err
		}
	}

	return nil
}

// UpdateSubscriptionConfig 原子更新指定订阅源的名称、来源地址、来源类型、格式、代理偏好与节点排除正则。
func (s *Store) UpdateSubscriptionConfig(id string, patch SubscriptionConfigPatch) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return Subscription{}, err
	}

	name := strings.TrimSpace(patch.Name)
	if name == "" {
		return Subscription{}, fmt.Errorf("update subscription %s: empty name: %w", id, ErrInvalidConfig)
	}
	trimmedURL := strings.TrimSpace(patch.URL)
	if trimmedURL == "" {
		return Subscription{}, fmt.Errorf("update subscription %s: empty url: %w", id, ErrInvalidConfig)
	}
	kind, err := normalizeSourceKind(patch.SourceKind, trimmedURL)
	if err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return Subscription{}, fmt.Errorf("update subscription %s: %w", id, ErrNotFound)
	}

	subs[idx].Name = name
	subs[idx].URL = trimmedURL
	subs[idx].SourceKind = kind
	subs[idx].Format = strings.TrimSpace(patch.Format)
	subs[idx].UseProxy = patch.UseProxy
	subs[idx].ExcludePattern = strings.TrimSpace(patch.ExcludePattern)

	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return subs[idx], nil
}

// UpdateSubscriptionMeta 更新指定订阅源的节点数、刷新时间与最近错误信息。
func (s *Store) UpdateSubscriptionMeta(id string, nodeCount int, updatedAt time.Time, lastErr string) (Subscription, error) {
	return s.UpdateSubscriptionRefresh(id, nodeCount, updatedAt, lastErr, nil)
}

// UpdateSubscriptionRefresh 原子更新指定订阅源的刷新元数据；当 userInfo 非空时同步写入机场流量与到期信息。
func (s *Store) UpdateSubscriptionRefresh(
	id string,
	nodeCount int,
	updatedAt time.Time,
	lastErr string,
	userInfo *SubscriptionUserInfo,
) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return Subscription{}, fmt.Errorf("update subscription %s: %w", id, ErrNotFound)
	}

	subs[idx].NodeCount = nodeCount
	subs[idx].UpdatedAt = updatedAt
	subs[idx].LastError = lastErr
	if userInfo != nil {
		subs[idx].UploadBytes = userInfo.UploadBytes
		subs[idx].DownloadBytes = userInfo.DownloadBytes
		subs[idx].TotalBytes = userInfo.TotalBytes
		subs[idx].ExpireUnix = userInfo.ExpireUnix
	}

	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return subs[idx], nil
}

// SetSubscriptionExclude 持久化更新指定订阅源的自定义节点排除正则。
func (s *Store) SetSubscriptionExclude(id, excludePattern string) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return Subscription{}, fmt.Errorf("set subscription exclude %s: %w", id, ErrNotFound)
	}

	subs[idx].ExcludePattern = strings.TrimSpace(excludePattern)
	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return subs[idx], nil
}

// SetSubscriptionProxy 持久化更新指定订阅源的代理拉取偏好（Direct 或 Proxy）。
func (s *Store) SetSubscriptionProxy(id string, useProxy bool) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return Subscription{}, fmt.Errorf("set subscription proxy %s: %w", id, ErrNotFound)
	}

	subs[idx].UseProxy = useProxy
	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return subs[idx], nil
}

// SetSubscriptionKiteRules 持久化更新指定订阅源是否启用 Kite 内置分流规则与分流 DNS 接管。
func (s *Store) SetSubscriptionKiteRules(id string, enabled bool) (Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return Subscription{}, err
	}

	subs, err := s.readSubscriptionsLocked()
	if err != nil {
		return Subscription{}, err
	}

	idx := slices.IndexFunc(subs, func(item Subscription) bool {
		return item.ID == id
	})
	if idx < 0 {
		return Subscription{}, fmt.Errorf("set subscription kite rules %s: %w", id, ErrNotFound)
	}

	val := enabled
	subs[idx].UseKiteRules = &val
	if err := s.writeSubscriptionsLocked(subs); err != nil {
		return Subscription{}, err
	}
	return subs[idx], nil
}

// SaveDraft 将候选 Profile 原子写入 drafts 目录，避免在校验前污染当前生效态。
func (s *Store) SaveDraft(id string, configJSON []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return err
	}
	if !json.Valid(configJSON) {
		return fmt.Errorf("save draft %s: %w", id, ErrInvalidConfig)
	}

	path := s.draftPath(id)
	if err := writeFileAtomic(path, configJSON, 0o600); err != nil {
		return fmt.Errorf("write draft %s: %w", id, err)
	}
	return nil
}

// ReadDraft 读取指定 Profile 的 Draft 配置字节。
func (s *Store) ReadDraft(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return nil, err
	}

	path := s.draftPath(id)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read draft %s: %w", id, ErrNotFound)
		}
		return nil, fmt.Errorf("read draft %s: %w", id, err)
	}
	return data, nil
}

// HasDraft 判断指定 Profile 是否存在待校验或待应用的 Draft 草稿。
func (s *Store) HasDraft(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return false
	}
	path := s.draftPath(id)
	_, err := os.Stat(path)
	return err == nil
}

// ApplyDraft 先执行外部校验回调，校验通过后通过临时文件与原子重命名切换为 Applied 状态、更新激活记录并清理已生效的 Draft。
func (s *Store) ApplyDraft(ctx context.Context, id string, validate func(context.Context, []byte) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("apply draft %s: %w", id, err)
	}
	if err := validateID(id); err != nil {
		return err
	}

	s.mu.Lock()
	draftPath := s.draftPath(id)
	draftData, err := os.ReadFile(draftPath)
	s.mu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read draft %s: %w", id, ErrNotFound)
		}
		return fmt.Errorf("read draft %s: %w", id, err)
	}

	if validate != nil {
		if err := validate(ctx, draftData); err != nil {
			return fmt.Errorf("validate draft %s: %w", id, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	appliedPath := s.appliedPath(id)
	if err := writeFileAtomic(appliedPath, draftData, 0o600); err != nil {
		return fmt.Errorf("write applied %s: %w", id, err)
	}

	st, err := s.readStateLocked()
	if err != nil {
		return err
	}
	st.ActiveProfileID = id
	if err := s.writeStateLocked(st); err != nil {
		return err
	}
	// Draft 已原子晋升为 Applied，清理草稿文件使 HasDraft 准确反映无待生效变更。
	if err := removeIfExists(s.draftPath(id)); err != nil {
		return fmt.Errorf("remove applied draft %s: %w", id, err)
	}
	return nil
}

// ReadApplied 读取指定 Profile 当前已生效的 Applied 配置字节。
func (s *Store) ReadApplied(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateID(id); err != nil {
		return nil, err
	}

	path := s.appliedPath(id)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read applied %s: %w", id, ErrNotFound)
		}
		return nil, fmt.Errorf("read applied %s: %w", id, err)
	}
	return data, nil
}

// State 读取当前持久化运行状态，首次启动尚未落盘时返回默认 Rule 模式。
func (s *Store) State() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.readStateLocked()
}

// SaveState 校验并原子持久化客户端运行状态。
func (s *Store) SaveState(st State) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	normalized, err := NormalizeState(st)
	if err != nil {
		return err
	}
	return s.writeStateLocked(normalized)
}

func (s *Store) readSubscriptionsLocked() ([]Subscription, error) {
	path := filepath.Join(s.dataDir, subscriptionsFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Subscription{}, nil
		}
		return nil, fmt.Errorf("read subscriptions: %w", err)
	}

	var subs []Subscription
	if err := json.Unmarshal(data, &subs); err != nil {
		return nil, fmt.Errorf("decode subscriptions: %w", err)
	}
	if subs == nil {
		subs = []Subscription{}
	}
	for i := range subs {
		// 兼容历史未写入 sourceKind 的持久化记录，按地址协议显式归类为 url 或 file。
		if strings.TrimSpace(subs[i].SourceKind) == "" {
			subs[i].SourceKind = inferSourceKind(subs[i].URL)
		}
	}
	return subs, nil
}

func (s *Store) writeSubscriptionsLocked(subs []Subscription) error {
	encoded, err := json.MarshalIndent(subs, "", "  ")
	if err != nil {
		return fmt.Errorf("encode subscriptions: %w", err)
	}
	encoded = append(encoded, '\n')
	path := filepath.Join(s.dataDir, subscriptionsFileName)
	if err := writeFileAtomic(path, encoded, 0o600); err != nil {
		return fmt.Errorf("write subscriptions: %w", err)
	}
	return nil
}

func (s *Store) readStateLocked() (State, error) {
	path := filepath.Join(s.dataDir, stateFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultState(), nil
		}
		return State{}, fmt.Errorf("read state: %w", err)
	}

	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("decode state: %w", err)
	}
	return applyStateDefaults(st), nil
}

func (s *Store) writeStateLocked(st State) error {
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	encoded = append(encoded, '\n')
	path := filepath.Join(s.dataDir, stateFileName)
	if err := writeFileAtomic(path, encoded, 0o600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	return nil
}

func (s *Store) draftPath(id string) string {
	return filepath.Join(s.dataDir, draftsDirName, id+".json")
}

func (s *Store) appliedPath(id string) string {
	return filepath.Join(s.dataDir, appliedDirName, id+".json")
}

// NormalizeState 校验并规范化客户端持久化偏好，供服务层在触发副作用前执行前置校验。
func NormalizeState(st State) (State, error) {
	if st.ActiveProfileID != "" {
		if err := validateID(st.ActiveProfileID); err != nil {
			return State{}, err
		}
	}

	mode := strings.ToLower(strings.TrimSpace(st.Mode))
	if mode == "" {
		mode = DefaultMode
	}
	switch mode {
	case "rule", "global", "direct":
		st.Mode = mode
	default:
		return State{}, fmt.Errorf("validate mode %q: %w", st.Mode, ErrInvalidMode)
	}

	theme := strings.ToLower(strings.TrimSpace(st.Theme))
	if theme == "" {
		theme = DefaultTheme
	}
	switch theme {
	case "system", "light", "dark":
		st.Theme = theme
	default:
		return State{}, fmt.Errorf("validate theme %q: %w", st.Theme, ErrInvalidTheme)
	}

	lang := strings.ToLower(strings.TrimSpace(st.Language))
	if lang == "" {
		lang = DefaultLanguage
	}
	switch lang {
	case "system", "zh", "en":
		st.Language = lang
	default:
		return State{}, fmt.Errorf("validate language %q: %w", st.Language, ErrInvalidLanguage)
	}

	if st.MixedPort == 0 {
		st.MixedPort = DefaultMixedPort
	}
	if st.MixedPort < 1 || st.MixedPort > 65535 {
		return State{}, fmt.Errorf("validate mixed port %d: %w", st.MixedPort, ErrInvalidPort)
	}

	logLevel := strings.ToLower(strings.TrimSpace(st.LogLevel))
	if logLevel == "" {
		logLevel = DefaultLogLevel
	}
	switch logLevel {
	case "error", "info", "debug":
		st.LogLevel = logLevel
	default:
		return State{}, fmt.Errorf("validate log level %q: %w", st.LogLevel, ErrInvalidLogLevel)
	}

	if st.ShowTraySpeed == nil {
		showSpeed := false
		st.ShowTraySpeed = &showSpeed
	}
	if st.AutoCheckUpdate == nil {
		autoCheck := true
		st.AutoCheckUpdate = &autoCheck
	}
	if st.VPNCompat == nil {
		vpnCompat := true
		st.VPNCompat = &vpnCompat
	}
	if st.VPNExcludeCIDRs == nil {
		st.VPNExcludeCIDRs = []string{}
	}
	if st.VPNInternalDomains == nil {
		st.VPNInternalDomains = []string{}
	}
	if st.VPNBypassProcesses == nil {
		st.VPNBypassProcesses = []string{}
	}
	if st.UpdateIntervalHours == 0 {
		st.UpdateIntervalHours = DefaultUpdateIntervalHours
	}
	switch st.UpdateIntervalHours {
	case 1, 6, 12, 24:
	default:
		return State{}, fmt.Errorf("validate update interval %d: %w", st.UpdateIntervalHours, ErrInvalidUpdateInterval)
	}

	if st.VPNCompat == nil {
		compat := true
		st.VPNCompat = &compat
	}
	normalizedCIDRs, err := normalizeVPNCIDRs(st.VPNExcludeCIDRs)
	if err != nil {
		return State{}, err
	}
	st.VPNExcludeCIDRs = normalizedCIDRs

	normalizedDomains, err := normalizeVPNDomains(st.VPNInternalDomains)
	if err != nil {
		return State{}, err
	}
	st.VPNInternalDomains = normalizedDomains
	st.VPNBypassProcesses = normalizeStringList(st.VPNBypassProcesses)

	return st, nil
}

func normalizeVPNCIDRs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		var normalized string
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			normalized = prefix.Masked().String()
		} else if addr, err := netip.ParseAddr(trimmed); err == nil {
			normalized = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else {
			return nil, fmt.Errorf("validate vpn exclude %q: %w", item, ErrInvalidVPNCIDR)
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

func normalizeVPNDomains(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		trimmed := strings.ToLower(strings.TrimSpace(item))
		trimmed = strings.TrimPrefix(trimmed, "*.")
		trimmed = strings.TrimPrefix(trimmed, ".")
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, " \t\r\n/") {
			return nil, fmt.Errorf("validate vpn internal domain %q: %w", item, ErrInvalidVPNDomain)
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out, nil
}

func normalizeStringList(raw []string) []string {
	if len(raw) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func defaultState() State {
	showSpeed := false
	autoCheck := true
	vpnCompat := true
	return State{
		Theme:               DefaultTheme,
		Language:            DefaultLanguage,
		MixedPort:           DefaultMixedPort,
		Mode:                DefaultMode,
		LogLevel:            DefaultLogLevel,
		ShowTraySpeed:       &showSpeed,
		AutoCheckUpdate:     &autoCheck,
		UpdateIntervalHours: DefaultUpdateIntervalHours,
		VPNCompat:           &vpnCompat,
		VPNExcludeCIDRs:     []string{},
		VPNInternalDomains:  []string{},
		VPNBypassProcesses:  []string{},
	}
}

func applyStateDefaults(st State) State {
	if strings.TrimSpace(st.Mode) == "" {
		st.Mode = DefaultMode
	}
	if strings.TrimSpace(st.Theme) == "" {
		st.Theme = DefaultTheme
	}
	if strings.TrimSpace(st.Language) == "" {
		st.Language = DefaultLanguage
	}
	if st.MixedPort == 0 {
		st.MixedPort = DefaultMixedPort
	}
	if strings.TrimSpace(st.LogLevel) == "" {
		st.LogLevel = DefaultLogLevel
	}
	if st.ShowTraySpeed == nil {
		showSpeed := false
		st.ShowTraySpeed = &showSpeed
	}
	if st.AutoCheckUpdate == nil {
		autoCheck := true
		st.AutoCheckUpdate = &autoCheck
	}
	if st.VPNCompat == nil {
		vpnCompat := true
		st.VPNCompat = &vpnCompat
	}
	if st.VPNExcludeCIDRs == nil {
		st.VPNExcludeCIDRs = []string{}
	}
	if st.VPNInternalDomains == nil {
		st.VPNInternalDomains = []string{}
	}
	if st.VPNBypassProcesses == nil {
		st.VPNBypassProcesses = []string{}
	}
	if st.UpdateIntervalHours == 0 {
		st.UpdateIntervalHours = DefaultUpdateIntervalHours
	}
	return st
}

func normalizeSourceKind(rawKind, rawURL string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(rawKind))
	if trimmed == "" {
		return inferSourceKind(rawURL), nil
	}
	switch trimmed {
	case SourceKindURL, SourceKindFile:
		return trimmed, nil
	default:
		return "", fmt.Errorf("validate source kind %q: %w", rawKind, ErrInvalidConfig)
	}
}

func inferSourceKind(rawURL string) string {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return SourceKindURL
	}
	return SourceKindFile
}

func validateID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed != id {
		return fmt.Errorf("validate id %q: %w", id, ErrInvalidID)
	}
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return fmt.Errorf("validate id %q: %w", id, ErrInvalidID)
	}
	return nil
}

func generateID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".kite-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}

	cleanup = false
	return nil
}
