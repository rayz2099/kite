package ruleset

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultUpstreamBaseURL 指向 Kite 官方每日镜像的 rulesets-latest Release 下载前缀，用户可按需覆写为自建镜像。
	DefaultUpstreamBaseURL = "https://github.com/rayz2099/kite/releases/download/rulesets-latest"
	// DefaultSyncIntervalHours 为规则集后台自动同步的默认间隔小时数。
	DefaultSyncIntervalHours = 24

	// SourceKindURL 表示规则集来自远程 HTTP(S) 地址。
	SourceKindURL = "url"
	// SourceKindFile 表示规则集来自本机文件系统路径。
	SourceKindFile = "file"

	// FormatBinary 表示 sing-box 编译后的二进制规则集（.srs）。
	FormatBinary = "binary"
	// FormatSource 表示 sing-box 明文 JSON 规则集（.json）。
	FormatSource = "source"

	// ActionProxy 表示命中该规则集的流量走代理出站。
	ActionProxy = "proxy"
	// ActionDirect 表示命中该规则集的流量直连出站。
	ActionDirect = "direct"
	// ActionReject 表示命中该规则集的流量直接拒绝。
	ActionReject = "reject"

	configFileName        = "rulesets.json"
	cacheDirName          = "rulesets"
	metaFileName          = "meta.json"
	directDownloadDetour  = "direct-out"
	proxyDownloadDetour   = "proxy-out"
	defaultUpdateInterval = "1d"
)

var (
	// ErrInvalidDataDir 表示规则集持久化根目录为空。
	ErrInvalidDataDir = errors.New("invalid ruleset data directory")
	// ErrNilFetcher 表示执行远程同步时未注入 Fetcher 实现。
	ErrNilFetcher = errors.New("ruleset fetcher is nil")
	// ErrInvalidInterval 表示自动同步间隔不在 6/12/24/168 小时允许集合内。
	ErrInvalidInterval = errors.New("invalid sync interval hours")
	// ErrInvalidUpstreamURL 表示上游镜像基址不是合法的 HTTP(S) 地址。
	ErrInvalidUpstreamURL = errors.New("invalid upstream base url")
	// ErrInvalidTag 表示规则集 Tag 为空或包含非法字符。
	ErrInvalidTag = errors.New("invalid ruleset tag")
	// ErrInvalidSourceKind 表示规则集来源类型不在 url/file 允许集合内。
	ErrInvalidSourceKind = errors.New("invalid ruleset source kind")
	// ErrInvalidSource 表示规则集源地址或本地文件路径不合法。
	ErrInvalidSource = errors.New("invalid ruleset source")
	// ErrInvalidFormat 表示规则集格式不在 binary/source 允许集合内。
	ErrInvalidFormat = errors.New("invalid ruleset format")
	// ErrInvalidAction 表示规则集动作不在 proxy/direct/reject 允许集合内。
	ErrInvalidAction = errors.New("invalid ruleset action")
	// ErrBuiltinTagReserved 表示尝试新增或删除与内置规则集重名的 Tag。
	ErrBuiltinTagReserved = errors.New("builtin ruleset tag is reserved")
	// ErrAlreadyExists 表示同名自定义规则集已存在。
	ErrAlreadyExists = errors.New("custom ruleset already exists")
	// ErrNotFound 表示目标自定义规则集不存在。
	ErrNotFound = errors.New("custom ruleset not found")
	// ErrEmptyPayload 表示远端返回了空内容，拒绝覆盖已有本地缓存。
	ErrEmptyPayload = errors.New("empty ruleset payload")
	// ErrAllSyncFailed 表示本次同步的所有目标均失败。
	ErrAllSyncFailed = errors.New("all ruleset sync targets failed")
)

// Fetcher 定义规则集远程拉取接口，复用订阅拉取能力并便于在单测中注入桩实现。
type Fetcher interface {
	FetchWithProxy(ctx context.Context, rawURL, proxyURL string) ([]byte, error)
}

// BuiltinSpec 描述单个内置规则集的元信息，与每日同步工作流产出的资产文件名严格对应。
type BuiltinSpec struct {
	Tag    string `json:"tag"`
	Name   string `json:"name"`
	File   string `json:"file"`
	Format string `json:"format"`
	Action string `json:"action"`
}

// CustomRuleSet 描述用户自定义的扩展规则集配置。
type CustomRuleSet struct {
	Tag        string `json:"tag"`
	Name       string `json:"name"`
	SourceKind string `json:"sourceKind"`
	Source     string `json:"source"`
	Format     string `json:"format"`
	Action     string `json:"action"`
	Enabled    bool   `json:"enabled"`
}

// Config 描述规则集管理器的持久化配置，保存在 <DataDir>/rulesets.json。
type Config struct {
	AutoSync          bool            `json:"autoSync"`
	SyncIntervalHours int             `json:"syncIntervalHours"`
	UseProxy          bool            `json:"useProxy"`
	UpstreamBaseURL   string          `json:"upstreamBaseUrl"`
	Custom            []CustomRuleSet `json:"custom"`
}

// ItemStatus 汇报单个内置或自定义规则集的缓存状态与元信息，供 UI 展示。
type ItemStatus struct {
	Tag        string    `json:"tag"`
	Name       string    `json:"name"`
	Builtin    bool      `json:"builtin"`
	Format     string    `json:"format"`
	Action     string    `json:"action"`
	Enabled    bool      `json:"enabled"`
	Cached     bool      `json:"cached"`
	LocalPath  string    `json:"localPath"`
	SizeBytes  int64     `json:"sizeBytes"`
	UpdatedAt  time.Time `json:"updatedAt"`
	URL        string    `json:"url"`
	SourceKind string    `json:"sourceKind"`
}

// SyncItemResult 记录单条规则集在一次同步中的结果与错误详情。
type SyncItemResult struct {
	Tag       string    `json:"tag"`
	Success   bool      `json:"success"`
	SizeBytes int64     `json:"sizeBytes"`
	UpdatedAt time.Time `json:"updatedAt"`
	Error     string    `json:"error,omitempty"`
}

// SyncResult 汇总一次 SyncAll 调用的逐项结果与整体统计。
type SyncResult struct {
	Items     []SyncItemResult `json:"items"`
	Succeeded int              `json:"succeeded"`
	Failed    int              `json:"failed"`
	SyncedAt  time.Time        `json:"syncedAt"`
}

// BuiltinRuleSets 返回所有内置规则集的只读副本，避免包级可变状态被调用方修改。
func BuiltinRuleSets() []BuiltinSpec {
	return []BuiltinSpec{
		{
			Tag:    "geoip-cn",
			Name:   "GeoIP CN",
			File:   "geoip-cn.srs",
			Format: FormatBinary,
			Action: ActionDirect,
		},
		{
			Tag:    "geosite-cn",
			Name:   "GeoSite CN",
			File:   "geosite-geolocation-cn.srs",
			Format: FormatBinary,
			Action: ActionDirect,
		},
		{
			Tag:    "ad-block",
			Name:   "AdBlock Reject",
			File:   "adblock_reject.srs",
			Format: FormatBinary,
			Action: ActionReject,
		},
		{
			Tag:    "chrome-doh",
			Name:   "Chrome DoH",
			File:   "chrome-doh.json",
			Format: FormatSource,
			Action: ActionReject,
		},
	}
}

// DefaultConfig 返回规则集管理器的默认配置。
func DefaultConfig() Config {
	return Config{
		AutoSync:          true,
		SyncIntervalHours: DefaultSyncIntervalHours,
		UseProxy:          false,
		UpstreamBaseURL:   DefaultUpstreamBaseURL,
		Custom:            []CustomRuleSet{},
	}
}

// cloneConfig 深拷贝 Config，确保外部修改不会污染管理器内部状态。
func cloneConfig(cfg Config) Config {
	cloned := cfg
	if cfg.Custom == nil {
		cloned.Custom = []CustomRuleSet{}
	} else {
		cloned.Custom = slices.Clone(cfg.Custom)
	}
	return cloned
}

// isAllowedInterval 校验同步周期是否在产品约定的离散档位内。
func isAllowedInterval(hours int) bool {
	switch hours {
	case 6, 12, 24, 168:
		return true
	default:
		return false
	}
}

// isBuiltinTag 判断给定 Tag 是否属于内置规则集保留标识。
func isBuiltinTag(tag string) bool {
	for _, spec := range BuiltinRuleSets() {
		if spec.Tag == tag {
			return true
		}
	}
	return false
}

// findBuiltinSpec 按 Tag 查找内置规则集定义。
func findBuiltinSpec(tag string) (BuiltinSpec, bool) {
	for _, spec := range BuiltinRuleSets() {
		if spec.Tag == tag {
			return spec, true
		}
	}
	return BuiltinSpec{}, false
}

// validateHTTPURL 校验远程地址必须为带 Host 的 HTTP(S) URL。
func validateHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(parsed.Scheme)
	validScheme := scheme == "http" || scheme == "https"
	if !validScheme || parsed.Host == "" {
		return "", errors.New("must be http or https url with host")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// validateTag 限制规则集 Tag 仅由安全字符组成，防止缓存文件名路径穿越。
func validateTag(tag string) error {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" || trimmed != tag {
		return ErrInvalidTag
	}
	for _, ch := range trimmed {
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		isPunct := ch == '-' || ch == '_'
		if !isLower && !isUpper && !isDigit && !isPunct {
			return ErrInvalidTag
		}
	}
	return nil
}

// normalizeCustom 校验并规范化自定义规则集字段。
func normalizeCustom(cs CustomRuleSet) (CustomRuleSet, error) {
	if err := validateTag(cs.Tag); err != nil {
		return CustomRuleSet{}, fmt.Errorf("validate tag %q: %w", cs.Tag, err)
	}
	if isBuiltinTag(cs.Tag) {
		return CustomRuleSet{}, fmt.Errorf("validate tag %q: %w", cs.Tag, ErrBuiltinTagReserved)
	}

	kind := strings.ToLower(strings.TrimSpace(cs.SourceKind))
	switch kind {
	case SourceKindURL:
		cleanURL, err := validateHTTPURL(cs.Source)
		if err != nil {
			return CustomRuleSet{}, fmt.Errorf("validate custom url %q: %w", cs.Source, ErrInvalidSource)
		}
		cs.Source = cleanURL
	case SourceKindFile:
		cleanPath := strings.TrimSpace(cs.Source)
		if cleanPath == "" {
			return CustomRuleSet{}, fmt.Errorf("validate custom file path: %w", ErrInvalidSource)
		}
		cs.Source = filepath.Clean(cleanPath)
	default:
		return CustomRuleSet{}, fmt.Errorf("validate source kind %q: %w", cs.SourceKind, ErrInvalidSourceKind)
	}
	cs.SourceKind = kind

	format := strings.ToLower(strings.TrimSpace(cs.Format))
	if format != FormatBinary && format != FormatSource {
		return CustomRuleSet{}, fmt.Errorf("validate format %q: %w", cs.Format, ErrInvalidFormat)
	}
	cs.Format = format

	action := strings.ToLower(strings.TrimSpace(cs.Action))
	if action != ActionProxy && action != ActionDirect && action != ActionReject {
		return CustomRuleSet{}, fmt.Errorf("validate action %q: %w", cs.Action, ErrInvalidAction)
	}
	cs.Action = action

	name := strings.TrimSpace(cs.Name)
	if name == "" {
		name = cs.Tag
	}
	cs.Name = name

	return cs, nil
}

// normalizeConfig 校验并规范化整份 Config，确保落盘前所有字段合法且无重名自定义 Tag。
func normalizeConfig(cfg Config) (Config, error) {
	if !isAllowedInterval(cfg.SyncIntervalHours) {
		return Config{}, fmt.Errorf("validate interval %d: %w", cfg.SyncIntervalHours, ErrInvalidInterval)
	}
	baseURL, err := validateHTTPURL(cfg.UpstreamBaseURL)
	if err != nil {
		return Config{}, fmt.Errorf("validate upstream base url %q: %w", cfg.UpstreamBaseURL, ErrInvalidUpstreamURL)
	}

	seen := make(map[string]struct{}, len(cfg.Custom))
	normalizedCustom := make([]CustomRuleSet, 0, len(cfg.Custom))
	for _, item := range cfg.Custom {
		cleanItem, itemErr := normalizeCustom(item)
		if itemErr != nil {
			return Config{}, itemErr
		}
		if _, dup := seen[cleanItem.Tag]; dup {
			return Config{}, fmt.Errorf("duplicate custom tag %q: %w", cleanItem.Tag, ErrAlreadyExists)
		}
		seen[cleanItem.Tag] = struct{}{}
		normalizedCustom = append(normalizedCustom, cleanItem)
	}

	return Config{
		AutoSync:          cfg.AutoSync,
		SyncIntervalHours: cfg.SyncIntervalHours,
		UseProxy:          cfg.UseProxy,
		UpstreamBaseURL:   baseURL,
		Custom:            normalizedCustom,
	}, nil
}
