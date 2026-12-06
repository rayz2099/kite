package rule

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	// MatchDomain 表示精确域名匹配，仅命中完全一致的主机名。
	MatchDomain = "domain"
	// MatchDomainSuffix 表示域名后缀匹配，命中自身及所有子域名。
	MatchDomainSuffix = "domain_suffix"
	// MatchDomainKeyword 表示域名关键字子串匹配。
	MatchDomainKeyword = "domain_keyword"
	// MatchIPCIDR 表示目标 IP 网段匹配。
	MatchIPCIDR = "ip_cidr"
	// MatchProcessName 表示发起连接的本机进程名匹配。
	MatchProcessName = "process_name"

	// ActionProxy 表示命中规则后走代理出站（proxy-out）。
	ActionProxy = "proxy"
	// ActionDirect 表示命中规则后直连出站（direct-out）。
	ActionDirect = "direct"
	// ActionReject 表示命中规则后直接拒绝连接。
	ActionReject = "reject"

	// OutboundProxy 是 sing-box 代理选择器出站标签。
	OutboundProxy = "proxy-out"
	// OutboundDirect 是 sing-box 直连出站标签。
	OutboundDirect = "direct-out"

	// RuleSetGeoIPCN 是中国大陆 IP 段内置规则集标签。
	RuleSetGeoIPCN = "geoip-cn"
	// RuleSetGeoSiteCN 是中国大陆域名内置规则集标签。
	RuleSetGeoSiteCN = "geosite-cn"
	// RuleSetAdBlock 是广告拦截内置规则集标签。
	RuleSetAdBlock = "ad-block"
)

var (
	// ErrInvalidStoreDir 表示规则持久化根目录为空或非法。
	ErrInvalidStoreDir = errors.New("invalid rule store data directory")
	// ErrInvalidMatchType 表示自定义规则的匹配类型不在支持枚举内。
	ErrInvalidMatchType = errors.New("invalid rule match type")
	// ErrInvalidAction 表示规则动作不在 proxy/direct/reject 合法范围内。
	ErrInvalidAction = errors.New("invalid rule action")
	// ErrEmptyRuleValue 表示自定义规则的匹配目标为空。
	ErrEmptyRuleValue = errors.New("empty rule value")
	// ErrInvalidIPCIDR 表示 ip_cidr 规则值不是合法的 CIDR 前缀。
	ErrInvalidIPCIDR = errors.New("invalid ip_cidr value")
	// ErrDuplicateRuleID 表示存在重复的自定义规则 ID。
	ErrDuplicateRuleID = errors.New("duplicate custom rule id")
)

var (
	cnDirectSuffixes = []string{
		"cn",
		"aliyun.com",
		"codeup.aliyun.com",
		"huaweicloud.com",
		"myhuaweicloud.com",
	}

	privateDirectSuffixes = []string{
		"localhost",
		"local",
		"internal",
		"lan",
	}

	tailscaleSuffixes = []string{
		"tailscale.com",
		"tailscale.io",
		"ts.net",
	}

	privateDirectCIDRs = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
	}

	// 精选 AI 与开发者服务域名后缀，确保在开启 CNDirect 时仍强制走代理且不含任何个人私有域名。
	aiProxySuffixes = []string{
		"ai.studio",
		"anthropic.com",
		"character.ai",
		"chatgpt.com",
		"claude.ai",
		"claude.com",
		"claudeusercontent.com",
		"codeium.com",
		"cohere.ai",
		"cohere.com",
		"cursor.com",
		"cursor.sh",
		"deepmind.com",
		"deepmind.google",
		"discord.com",
		"discord.gg",
		"elevenlabs.io",
		"fireworks.ai",
		"gemini.google",
		"github.com",
		"githubusercontent.com",
		"google.com",
		"googleapis.com",
		"grok.com",
		"grok.me",
		"groq.com",
		"gstatic.com",
		"hf.co",
		"hf.space",
		"huggingface.co",
		"meta.ai",
		"midjourney.com",
		"mistral.ai",
		"notebooklm.google",
		"oaistatic.com",
		"oaiusercontent.com",
		"ollama.com",
		"openai.com",
		"openrouter.ai",
		"perplexity.ai",
		"poe.com",
		"pplx.ai",
		"replicate.com",
		"sora.com",
		"stability.ai",
		"t.co",
		"together.ai",
		"twimg.com",
		"twitter.com",
		"v2ex.com",
		"v2exassets.com",
		"windsurf.com",
		"x.ai",
		"x.com",
	}
)

// Presets 控制零配置三层路由引擎的内置场景开关。
type Presets struct {
	CNDirect      bool `json:"cnDirect"`
	PrivateDirect bool `json:"privateDirect"`
	BlockQUIC     bool `json:"blockQuic"`
	AIProxy       bool `json:"aiProxy"`
	AdBlock       bool `json:"adBlock"`
}

// CustomRule 描述用户手工配置的最高优先级路由规则。
type CustomRule struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	MatchType string `json:"matchType"`
	Value     string `json:"value"`
	Action    string `json:"action"`
}

// Config 汇总内置预设开关与用户自定义规则列表，对应本地 rules.json 持久化结构。
type Config struct {
	Presets     Presets      `json:"presets"`
	CustomRules []CustomRule `json:"customRules"`
}

// DefaultConfig 返回开箱即用的零配置默认路由策略。
func DefaultConfig() Config {
	return Config{
		Presets: Presets{
			CNDirect:      true,
			PrivateDirect: true,
			BlockQUIC:     true,
			AIProxy:       true,
			AdBlock:       false,
		},
		CustomRules: []CustomRule{},
	}
}

// AIProxySuffixes 返回精选 AI 与开发者代理域名后缀的独立副本，供路由与 DNS 共享。
func AIProxySuffixes() []string {
	return slices.Clone(aiProxySuffixes)
}

// CNDirectSuffixes 返回中国云服务及 .cn 直连后缀的独立副本。
func CNDirectSuffixes() []string {
	return slices.Clone(cnDirectSuffixes)
}

// PrivateDirectSuffixes 返回局域网与本机直连后缀的独立副本。
func PrivateDirectSuffixes() []string {
	return slices.Clone(privateDirectSuffixes)
}

// TailscaleSuffixes 返回 Tailscale 控制面与 MagicDNS 后缀的独立副本。
func TailscaleSuffixes() []string {
	return slices.Clone(tailscaleSuffixes)
}

// Normalize 规整配置中的空白与大小写，避免因用户输入格式差异导致匹配失效。
func (c Config) Normalize() Config {
	out := Config{
		Presets:     c.Presets,
		CustomRules: make([]CustomRule, 0, len(c.CustomRules)),
	}
	for _, item := range c.CustomRules {
		norm := normalizeCustomRule(item)
		out.CustomRules = append(out.CustomRules, norm)
	}
	return out
}

// Validate 校验所有自定义规则的匹配类型、动作枚举与值格式，拒绝非法配置静默落盘。
func (c Config) Validate() error {
	seenIDs := make(map[string]struct{}, len(c.CustomRules))
	for i, item := range c.CustomRules {
		if item.ID != "" {
			if _, exists := seenIDs[item.ID]; exists {
				return fmt.Errorf("custom rule[%d] id %q: %w", i, item.ID, ErrDuplicateRuleID)
			}
			seenIDs[item.ID] = struct{}{}
		}
		if err := validateCustomRule(item); err != nil {
			return fmt.Errorf("custom rule[%d]: %w", i, err)
		}
	}
	return nil
}

func normalizeCustomRule(item CustomRule) CustomRule {
	matchType := strings.ToLower(strings.TrimSpace(item.MatchType))
	action := strings.ToLower(strings.TrimSpace(item.Action))
	val := strings.TrimSpace(item.Value)

	switch matchType {
	case MatchDomain, MatchDomainKeyword:
		val = strings.ToLower(val)
	case MatchDomainSuffix:
		val = strings.TrimPrefix(strings.ToLower(val), ".")
	}

	return CustomRule{
		ID:        strings.TrimSpace(item.ID),
		Enabled:   item.Enabled,
		MatchType: matchType,
		Value:     val,
		Action:    action,
	}
}

func validateCustomRule(item CustomRule) error {
	if !isValidMatchType(item.MatchType) {
		return fmt.Errorf("matchType %q: %w", item.MatchType, ErrInvalidMatchType)
	}
	if !isValidAction(item.Action) {
		return fmt.Errorf("action %q: %w", item.Action, ErrInvalidAction)
	}
	if item.Value == "" {
		return ErrEmptyRuleValue
	}
	if item.MatchType == MatchIPCIDR {
		if _, err := netip.ParsePrefix(item.Value); err != nil {
			return fmt.Errorf("%q: %w", item.Value, ErrInvalidIPCIDR)
		}
	}
	return nil
}

func isValidMatchType(matchType string) bool {
	switch matchType {
	case MatchDomain, MatchDomainSuffix, MatchDomainKeyword, MatchIPCIDR, MatchProcessName:
		return true
	default:
		return false
	}
}

func isValidAction(action string) bool {
	switch action {
	case ActionProxy, ActionDirect, ActionReject:
		return true
	default:
		return false
	}
}
