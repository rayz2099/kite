package profile

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/rule"
)

const (
	defaultCacheFileName  = "cache.db"
	defaultTUNIPv4Address = "198.18.0.1/30"
	defaultTUNIPv6Address = "fdfe:dcba:9876::1/126"
)

//go:embed templates/tun.json
var templateFS embed.FS

var (
	// ErrUnsupportedPlatform 表示目标平台不在内置模板支持列表内（仅支持 darwin/windows/linux）。
	ErrUnsupportedPlatform = errors.New("unsupported platform")
	// ErrEmptyNodes 表示模板合成缺少可用出站节点，禁止产出空节点骨架。
	ErrEmptyNodes = errors.New("no outbound nodes provided")
	// ErrInvalidConfig 表示原生配置或节点数据不符合 sing-box JSON 结构要求。
	ErrInvalidConfig = errors.New("invalid profile config")
)

// SynthOptions 定义 Profile 合成输入，隔离平台模板、本地覆盖设置与订阅节点来源。
type SynthOptions struct {
	// Platform 指定目标操作系统模板（"darwin"、"windows" 或 "linux"）。
	Platform string
	// TUNEnabled 控制最终配置是否包含 tun-in 虚拟网卡入站。
	TUNEnabled bool
	// SystemProxyEnabled 控制 mixed 入站是否开启系统代理，始终覆盖订阅默认值。
	SystemProxyEnabled bool
	// AllowLAN 控制 mixed 入站监听地址为 0.0.0.0（开启）或 127.0.0.1（关闭），始终优先覆盖订阅默认值。
	AllowLAN bool
	// MixedPort 大于 0 时覆盖 mixed 入站的监听端口。
	MixedPort int
	// Mode 非空时覆盖 experimental.clash_api.default_mode。
	Mode string
	// DataDir 非空时强制覆盖 experimental.cache_file.path 到该目录下的 cache.db，避免特权进程写入只读根目录。
	DataDir string
	// Nodes 为订阅解析产出的 sing-box 出站对象列表。
	Nodes []map[string]any
	// NativeConfig 在订阅为原生 sing-box JSON 时传入，跳过模板节点注入而仅应用本地覆盖。
	NativeConfig []byte
	// UseKiteRules 为 true 且 RuleConfig/DNSConfig 均非空时，使用 Kite 内置分流规则与分流 DNS 接管配置。
	UseKiteRules bool
	// VPNCompat 控制 TUN 排除私网网段与企业 VPN 进程直连放行。
	VPNCompat bool
	// VPNExcludeCIDRs 追加排除出 TUN 路由表的企业私网/公网网关 CIDR。
	VPNExcludeCIDRs []string
	// VPNInternalDomains 声明的企业内网域名后缀，将自动走系统 DNS 并直连。
	VPNInternalDomains []string
	// VPNBypassProcesses 追加直连放行的企业 VPN 进程名。
	VPNBypassProcesses []string
	// RuleConfig 为 Kite 内置路由规则配置。
	RuleConfig *rule.Config
	// DNSConfig 为 Kite 内置分流 DNS 配置。
	DNSConfig *dns.Config
	// RuleSets 为 sing-box 1.14+ route.rule_set 条目列表。
	RuleSets []map[string]any
	// CustomRuleSetRefs 为自定义规则集及其动作映射列表。
	CustomRuleSetRefs []rule.CustomRuleSetRef
	// MITM 非空时将 Root CA 路径与抓包范围表注入生成的 sing-box 配置。
	MITM *MITMSynthConfig
}

// MITMSynthConfig 定义注入 sing-box 配置的 MITM 引擎参数（由 Kite 控制面统一持有 CA 与持久化状态）。
type MITMSynthConfig struct {
	CertificatePath string             `json:"certificate_path"`
	KeyPath         string             `json:"key_path"`
	Enabled         bool               `json:"enabled"`
	MaxBodyBytes    int                `json:"max_body_bytes,omitempty"`
	SkipMediaBody   bool               `json:"skip_media_body"`
	ScopeRestricted bool               `json:"scope_restricted"`
	Scopes          []mitm.Scope       `json:"scopes,omitempty"`
	Rewrites        []mitm.RewriteRule `json:"rewrites,omitempty"`
}

// Synthesize 将订阅节点与内置平台模板合成为可直接交由 sing-box Core 校验运行的完整 JSON 配置。
func Synthesize(opts SynthOptions) ([]byte, error) {
	if len(opts.NativeConfig) > 0 {
		return synthesizeNative(opts)
	}

	if len(opts.Nodes) == 0 {
		return nil, fmt.Errorf("synthesize profile: %w", ErrEmptyNodes)
	}

	rawTemplate, err := loadTemplateBytes(opts.Platform)
	if err != nil {
		return nil, err
	}

	var doc map[string]any
	if err := json.Unmarshal(rawTemplate, &doc); err != nil {
		return nil, fmt.Errorf("parse embedded template: %w", err)
	}

	if err := injectNodes(doc, opts.Nodes); err != nil {
		return nil, err
	}

	templateRuleSets := extractTemplateRuleSets(doc)
	if !opts.TUNEnabled {
		stripTUNInbound(doc)
	} else {
		applyPlatformTUNDefaults(doc, opts.Platform)
	}
	applyKiteRules(doc, withDefaultRuleAndDNS(opts, templateRuleSets))
	applyLocalOverrides(doc, opts)

	return marshalConfig(doc)
}

// IsMinimalSingBoxConfig 判断原始 sing-box JSON 是否为缺少入站或路由段的最小通用配置（如仅含 outbounds 的三端通用 kite.json）。
func IsMinimalSingBoxConfig(raw []byte) bool {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return false
	}
	return isMinimalSingBoxDoc(doc)
}

func isMinimalSingBoxDoc(doc map[string]any) bool {
	if _, ok := doc["outbounds"].([]any); !ok {
		return false
	}
	for _, key := range []string{"inbounds", "route"} {
		val, exists := doc[key]
		if !exists || val == nil {
			return true
		}
	}
	return false
}

func synthesizeNative(opts SynthOptions) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(opts.NativeConfig, &doc); err != nil || doc == nil {
		return nil, fmt.Errorf("parse native config: %w", ErrInvalidConfig)
	}

	if _, ok := doc["outbounds"].([]any); !ok {
		return nil, fmt.Errorf("native config missing outbounds: %w", ErrInvalidConfig)
	}

	if isMinimalSingBoxDoc(doc) {
		return synthesizeMinimalNative(doc, opts)
	}

	if !opts.TUNEnabled {
		stripTUNInbound(doc)
	} else {
		ensureNativeTUNInbound(doc, opts.Platform)
	}
	applyKiteRules(doc, opts)
	applyLocalOverrides(doc, opts)

	return marshalConfig(doc)
}

// synthesizeMinimalNative 将仅含出站的跨平台通用 sing-box 配置合并到统一骨架模板，并自动应用 Kite 分流 DNS、路由与本地覆盖。
func synthesizeMinimalNative(doc map[string]any, opts SynthOptions) ([]byte, error) {
	rawTemplate, err := loadTemplateBytes(opts.Platform)
	if err != nil {
		return nil, err
	}

	var baseDoc map[string]any
	if err := json.Unmarshal(rawTemplate, &baseDoc); err != nil {
		return nil, fmt.Errorf("parse embedded template: %w", err)
	}

	templateRuleSets := extractTemplateRuleSets(baseDoc)
	for key, val := range doc {
		if val != nil {
			baseDoc[key] = val
		}
	}

	if !opts.TUNEnabled {
		stripTUNInbound(baseDoc)
	} else {
		ensureNativeTUNInbound(baseDoc, opts.Platform)
		applyPlatformTUNDefaults(baseDoc, opts.Platform)
	}

	applyKiteRules(baseDoc, withDefaultRuleAndDNS(opts, templateRuleSets))
	applyLocalOverrides(baseDoc, opts)

	return marshalConfig(baseDoc)
}

func withDefaultRuleAndDNS(opts SynthOptions, templateRuleSets []map[string]any) SynthOptions {
	effectiveOpts := opts
	effectiveOpts.UseKiteRules = true
	if effectiveOpts.RuleConfig == nil {
		defaultRule := rule.DefaultConfig()
		effectiveOpts.RuleConfig = &defaultRule
	}
	if effectiveOpts.DNSConfig == nil {
		defaultDNS := dns.DefaultConfig()
		effectiveOpts.DNSConfig = &defaultDNS
	}
	if len(effectiveOpts.RuleSets) == 0 && len(templateRuleSets) > 0 {
		effectiveOpts.RuleSets = templateRuleSets
	}
	return effectiveOpts
}

func extractTemplateRuleSets(doc map[string]any) []map[string]any {
	route, ok := doc["route"].(map[string]any)
	if !ok {
		return nil
	}
	rawList, ok := route["rule_set"].([]any)
	if !ok || len(rawList) == 0 {
		return nil
	}
	result := make([]map[string]any, 0, len(rawList))
	for _, item := range rawList {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		result = append(result, maps.Clone(obj))
	}
	return result
}

func loadTemplateBytes(platform string) ([]byte, error) {
	normalized := strings.ToLower(strings.TrimSpace(platform))
	switch normalized {
	case "darwin", "windows", "linux":
	default:
		return nil, fmt.Errorf("load template for platform %q: %w", platform, ErrUnsupportedPlatform)
	}

	const path = "templates/tun.json"
	data, err := templateFS.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read embedded template %s: %w", path, err)
	}
	return data, nil
}

func injectNodes(doc map[string]any, nodes []map[string]any) error {
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return fmt.Errorf("template missing outbounds: %w", ErrInvalidConfig)
	}

	nodeTags := make([]string, 0, len(nodes))
	for i, node := range nodes {
		tag, ok := node["tag"].(string)
		if !ok || strings.TrimSpace(tag) == "" {
			return fmt.Errorf("node[%d] missing tag: %w", i, ErrInvalidConfig)
		}
		cloned := maps.Clone(node)
		outbounds = append(outbounds, cloned)
		nodeTags = append(nodeTags, tag)
	}
	doc["outbounds"] = outbounds

	existingTags := make(map[string]struct{}, len(outbounds))
	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag, ok := obj["tag"].(string); ok && tag != "" {
			existingTags[tag] = struct{}{}
		}
	}

	selectorBase := []string{"url-test-out", "direct-out"}
	if _, hasBlock := existingTags["block-out"]; hasBlock {
		selectorBase = append(selectorBase, "block-out")
	}

	selectorOutbounds := make([]any, 0, len(selectorBase)+len(nodeTags))
	for _, baseTag := range selectorBase {
		selectorOutbounds = append(selectorOutbounds, baseTag)
	}
	for _, tag := range nodeTags {
		selectorOutbounds = append(selectorOutbounds, tag)
	}

	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if obj["type"] == "selector" {
			obj["outbounds"] = cloneAnySlice(selectorOutbounds)
		}
		if obj["tag"] == "url-test-out" {
			current, _ := obj["outbounds"].([]any)
			updated := make([]any, 0, len(current)+len(nodeTags))
			updated = append(updated, current...)
			for _, tag := range nodeTags {
				updated = append(updated, tag)
			}
			obj["outbounds"] = updated
		}
	}

	return nil
}

func stripTUNInbound(doc map[string]any) {
	tunTags := map[string]struct{}{"tun-in": {}}

	inbounds, ok := doc["inbounds"].([]any)
	if ok {
		kept := make([]any, 0, len(inbounds))
		for _, item := range inbounds {
			obj, ok := item.(map[string]any)
			if !ok {
				kept = append(kept, item)
				continue
			}
			if isTUNInbound(obj) {
				if tag, ok := obj["tag"].(string); ok && tag != "" {
					tunTags[tag] = struct{}{}
				}
				continue
			}
			kept = append(kept, item)
		}
		doc["inbounds"] = kept
	}

	route, ok := doc["route"].(map[string]any)
	if !ok {
		return
	}
	rules, ok := route["rules"].([]any)
	if !ok {
		return
	}
	keptRules := make([]any, 0, len(rules))
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			keptRules = append(keptRules, item)
			continue
		}
		if !stripTUNFromRule(rule, tunTags) {
			continue
		}
		keptRules = append(keptRules, item)
	}
	route["rules"] = keptRules
}

// stripTUNFromRule 剔除路由规则对已移除 TUN 入站的引用，兼容单字符串与数组两种 inbound 写法。
func stripTUNFromRule(rule map[string]any, tunTags map[string]struct{}) bool {
	raw, exists := rule["inbound"]
	if !exists {
		return true
	}

	switch val := raw.(type) {
	case string:
		_, isTUN := tunTags[val]
		return !isTUN
	case []any:
		if len(val) == 0 {
			return true
		}
		kept := make([]any, 0, len(val))
		for _, elem := range val {
			tag, ok := elem.(string)
			if ok {
				if _, isTUN := tunTags[tag]; isTUN {
					continue
				}
			}
			kept = append(kept, elem)
		}
		if len(kept) == 0 {
			return false
		}
		rule["inbound"] = kept
		return true
	default:
		return true
	}
}

func isLinuxPlatform(platform string) bool {
	return strings.EqualFold(strings.TrimSpace(platform), "linux")
}

// applyPlatformTUNDefaults 按目标平台调整 tun-in 默认行为。
// Linux 下必须启用 auto_redirect：sing-tun 的 nftables 链会先放行 route_exclude_address、
// 再劫持 dport 53 DNS，最后用自动收集的 local_address_set 放行局域网直连路由，
// 既解决策略路由 table 2022 吞掉入站回包（如 ping/SSH）的问题，又不破坏对网关 53 端口的 DNS 劫持。
func applyPlatformTUNDefaults(doc map[string]any, platform string) {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return
	}
	linux := isLinuxPlatform(platform)
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if !ok || !isTUNInbound(obj) {
			continue
		}
		if linux {
			obj["auto_redirect"] = true
		} else {
			delete(obj, "auto_redirect")
		}
	}
}

func ensureNativeTUNInbound(doc map[string]any, platform string) {
	inbounds, _ := doc["inbounds"].([]any)
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if ok && isTUNInbound(obj) {
			return
		}
	}

	defaultTUN := map[string]any{
		"type":                  "tun",
		"tag":                   "tun-in",
		"address":               []any{defaultTUNIPv4Address, defaultTUNIPv6Address},
		"auto_route":            true,
		"strict_route":          false,
		"stack":                 "mixed",
		"route_exclude_address": []any{"100.64.0.0/10", "fd7a:115c:a1e0::/48"},
	}
	if isLinuxPlatform(platform) {
		defaultTUN["auto_redirect"] = true
	}
	doc["inbounds"] = append(inbounds, defaultTUN)
}

// applyKiteRules 在启用 Kite 规则接管时，确保必需出站标签存在并用内置引擎替换 dns 与 route 段。
func applyKiteRules(doc map[string]any, opts SynthOptions) {
	if !opts.UseKiteRules || opts.RuleConfig == nil || opts.DNSConfig == nil {
		return
	}

	ensureKiteOutbounds(doc)
	normalizeOutboundDomainResolvers(doc)

	effectiveStrategy := cmp.Or(opts.DNSConfig.Normalize().Strategy, dns.StrategyIPv4Only)
	applyOutboundDomainStrategy(doc, effectiveStrategy)

	dnsOpts := dns.BuildOptions{
		Config:                 *opts.DNSConfig,
		CNDirect:               opts.RuleConfig.Presets.CNDirect,
		AIProxy:                opts.RuleConfig.Presets.AIProxy,
		PrivateDirect:          opts.RuleConfig.Presets.PrivateDirect,
		AIProxySuffixes:        rule.AIProxySuffixes(),
		InternalDomainSuffixes: opts.VPNInternalDomains,
		CustomDomainRules:      buildCustomDNSDomainRules(*opts.RuleConfig),
	}
	doc["dns"] = dns.BuildDNS(dnsOpts)

	routeOpts := rule.BuildOptions{
		Platform:           opts.Platform,
		TUNEnabled:         opts.TUNEnabled,
		VPNCompat:          opts.VPNCompat,
		VPNInternalDomains: opts.VPNInternalDomains,
		VPNBypassProcesses: opts.VPNBypassProcesses,
		ResolveStrategy:    effectiveStrategy,
		Config:             *opts.RuleConfig,
		RuleSets:           opts.RuleSets,
		CustomRuleSetRefs:  opts.CustomRuleSetRefs,
	}
	doc["route"] = rule.BuildRoute(routeOpts)
}

// buildCustomDNSDomainRules 将已启用的自定义域名路由规则映射为分流 DNS 规则，确保解析出口与路由动作一致。
func buildCustomDNSDomainRules(cfg rule.Config) []dns.CustomDomainRule {
	norm := cfg.Normalize()
	if len(norm.CustomRules) == 0 {
		return nil
	}
	out := make([]dns.CustomDomainRule, 0, len(norm.CustomRules))
	for _, cr := range norm.CustomRules {
		if !cr.Enabled || cr.Value == "" {
			continue
		}
		switch cr.MatchType {
		case rule.MatchDomain, rule.MatchDomainSuffix, rule.MatchDomainKeyword:
		default:
			continue
		}
		var server string
		switch cr.Action {
		case rule.ActionDirect:
			server = dns.ServerTagDirect
		case rule.ActionProxy:
			server = dns.ServerTagRemote
		default:
			continue
		}
		out = append(out, dns.CustomDomainRule{
			MatchType: cr.MatchType,
			Value:     cr.Value,
			Server:    server,
		})
	}
	return out
}

// ensureKiteOutbounds 为接管原生 sing-box JSON 补齐 direct-out / url-test-out / proxy-out，避免规则与 DNS 引用悬空标签。
func ensureKiteOutbounds(doc map[string]any) {
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return
	}

	var (
		hasDirectOut        bool
		hasURLTestOut       bool
		hasProxyOut         bool
		existingSelectorTag string
		existingURLTestTag  string
		proxyNodeTags       []string
	)

	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := obj["tag"].(string)
		outType, _ := obj["type"].(string)
		switch tag {
		case rule.OutboundDirect:
			hasDirectOut = true
		case "url-test-out":
			hasURLTestOut = true
		case rule.OutboundProxy:
			hasProxyOut = true
		}
		switch outType {
		case "selector":
			if existingSelectorTag == "" && tag != "" {
				existingSelectorTag = tag
			}
		case "urltest":
			if existingURLTestTag == "" && tag != "" {
				existingURLTestTag = tag
			}
		case "direct", "block", "dns", "":
			// 非代理节点出站不加入自动测速或代理候选列表。
		default:
			if tag != "" {
				proxyNodeTags = append(proxyNodeTags, tag)
			}
		}
	}

	if !hasDirectOut {
		outbounds = append(outbounds, map[string]any{
			"type": "direct",
			"tag":  rule.OutboundDirect,
		})
	}

	if !hasURLTestOut {
		if len(proxyNodeTags) > 0 {
			outbounds = append(outbounds, map[string]any{
				"type":      "urltest",
				"tag":       "url-test-out",
				"outbounds": stringsToAnySlice(proxyNodeTags),
				"url":       "https://www.gstatic.com/generate_204",
				"interval":  "3m",
				"tolerance": 50,
			})
		} else {
			fallbackTarget := rule.OutboundDirect
			if existingURLTestTag != "" {
				fallbackTarget = existingURLTestTag
			} else if existingSelectorTag != "" {
				fallbackTarget = existingSelectorTag
			}
			outbounds = append(outbounds, map[string]any{
				"type":      "selector",
				"tag":       "url-test-out",
				"outbounds": []any{fallbackTarget},
			})
		}
	}

	if !hasProxyOut {
		selectorOutbounds := []any{"url-test-out", rule.OutboundDirect}
		if len(proxyNodeTags) > 0 {
			for _, tag := range proxyNodeTags {
				selectorOutbounds = append(selectorOutbounds, tag)
			}
		} else if existingSelectorTag != "" && existingSelectorTag != rule.OutboundProxy {
			selectorOutbounds = append(selectorOutbounds, existingSelectorTag)
		}
		outbounds = append(outbounds, map[string]any{
			"type":      "selector",
			"tag":       rule.OutboundProxy,
			"outbounds": selectorOutbounds,
			"default":   "url-test-out",
		})
	}

	doc["outbounds"] = outbounds
}

// normalizeOutboundDomainResolvers 将历史或第三方订阅里的 DNS 标签映射为 Kite 内置分流 DNS 标签，
// 避免启用 Kite 规则接管后 sing-box 初始化出站时因找不到 domain_resolver 而报错。
func normalizeOutboundDomainResolvers(doc map[string]any) {
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return
	}
	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		raw, exists := obj["domain_resolver"]
		if !exists {
			continue
		}
		switch val := raw.(type) {
		case string:
			if mapped, changed := remapLegacyDNSTag(val); changed {
				obj["domain_resolver"] = mapped
			}
		case map[string]any:
			if srv, ok := val["server"].(string); ok {
				if mapped, changed := remapLegacyDNSTag(srv); changed {
					val["server"] = mapped
				}
			}
		}
	}
}

func remapLegacyDNSTag(tag string) (string, bool) {
	switch tag {
	case "default-cn-dns":
		return dns.ServerTagDirect, true
	case "default-out-dns":
		return dns.ServerTagRemote, true
	default:
		return tag, false
	}
}

// applyOutboundDomainStrategy 让 direct-out/internal-out 与未锁定策略的域名型代理节点统一跟随当前 DNS 策略，
// 同时跳过 IPv4/IPv6 字面量节点与已显式指定 strategy 的节点。
func applyOutboundDomainStrategy(doc map[string]any, strategy string) {
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return
	}
	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := obj["tag"].(string)
		switch tag {
		case rule.OutboundDirect:
			obj["domain_resolver"] = map[string]any{
				"server":   dns.ServerTagDirect,
				"strategy": strategy,
			}
			continue
		case "internal-out":
			obj["domain_resolver"] = map[string]any{
				"server":   dns.ServerTagSystem,
				"strategy": strategy,
			}
			continue
		}

		outType, _ := obj["type"].(string)
		switch outType {
		case "selector", "urltest", "direct", "block", "dns", "":
			continue
		}
		server, _ := obj["server"].(string)
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		if _, err := netip.ParseAddr(server); err == nil {
			continue
		}

		raw, exists := obj["domain_resolver"]
		if !exists || raw == nil {
			obj["domain_resolver"] = map[string]any{
				"server":   dns.ServerTagDial,
				"strategy": strategy,
			}
			continue
		}
		switch val := raw.(type) {
		case string:
			trimmed := strings.TrimSpace(val)
			if trimmed == "" {
				trimmed = dns.ServerTagDial
			}
			obj["domain_resolver"] = map[string]any{
				"server":   trimmed,
				"strategy": strategy,
			}
		case map[string]any:
			existingStrat, _ := val["strategy"].(string)
			if strings.TrimSpace(existingStrat) == "" {
				val["strategy"] = strategy
			}
		}
	}
}

func stringsToAnySlice(src []string) []any {
	dst := make([]any, len(src))
	for i, s := range src {
		dst[i] = s
	}
	return dst
}

// applyLocalOverrides 确保客户端本地设置（系统代理、局域网共享、混合端口与默认路由模式）始终优先覆盖订阅配置中的默认值。
func applyLocalOverrides(doc map[string]any, opts SynthOptions) {
	if mixed := findMixedInbound(doc); mixed != nil {
		// Linux 下 kite-helper 以 root 运行，sing-box 拒绝以 root 设置桌面用户会话的系统代理，
		// 因此始终关闭 Core 内置系统代理，改由非特权 GUI 进程在桌面会话内写入 KDE/GNOME 配置。
		if strings.EqualFold(strings.TrimSpace(opts.Platform), "linux") {
			mixed["set_system_proxy"] = false
		} else {
			mixed["set_system_proxy"] = opts.SystemProxyEnabled
		}
		if opts.AllowLAN {
			mixed["listen"] = "0.0.0.0"
		} else {
			mixed["listen"] = "127.0.0.1"
		}
		if opts.MixedPort > 0 {
			mixed["listen_port"] = opts.MixedPort
		}
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if exp, ok := doc["experimental"].(map[string]any); ok && exp != nil {
		if clashAPI, ok := exp["clash_api"].(map[string]any); ok && clashAPI != nil {
			// Kite 通过 UDS/Named Pipe 与进程内 ClashServer 交互，禁用 external_controller 避免无谓监听 19090 HTTP 端口。
			delete(clashAPI, "external_controller")
		}
	}
	if mode != "" {
		exp, ok := doc["experimental"].(map[string]any)
		if !ok || exp == nil {
			exp = map[string]any{}
			doc["experimental"] = exp
		}
		clashAPI, ok := exp["clash_api"].(map[string]any)
		if !ok || clashAPI == nil {
			clashAPI = map[string]any{}
			exp["clash_api"] = clashAPI
		}
		clashAPI["default_mode"] = mode
	}

	// 强制将 cache_file.path 重定向至用户应用数据目录，避免 macOS LaunchDaemon 在 CWD=/ 下触发只读文件系统错误。
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir != "" {
		if exp, ok := doc["experimental"].(map[string]any); ok && exp != nil {
			if cacheFile, ok := exp["cache_file"].(map[string]any); ok && cacheFile != nil {
				cacheFile["path"] = filepath.Join(dataDir, defaultCacheFileName)
			}
		}
	}

	if opts.TUNEnabled {
		ensureTUNIPv6Address(doc)
	}
	applyTUNRouteExcludes(doc, opts)
	applyMITMConfig(doc, opts.MITM)
}

// ensureTUNIPv6Address 为缺少 IPv6 前缀的 tun-in 补齐 ULA 地址以开启双栈 auto_route 防泄漏，
// 若原生配置已声明自定义 IPv6 前缀（含 legacy inet6_address）则保持不动。
func ensureTUNIPv6Address(doc map[string]any) {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return
	}
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if !ok || !isTUNInbound(obj) {
			continue
		}
		if hasIPv6Prefix(obj["inet6_address"]) || hasIPv6Prefix(obj["address"]) {
			continue
		}
		addrs, _ := obj["address"].([]any)
		addrs = append(slices.Clone(addrs), defaultTUNIPv6Address)
		obj["address"] = addrs
	}
}

func hasIPv6Prefix(raw any) bool {
	list, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, elem := range list {
		str, ok := elem.(string)
		if !ok {
			continue
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(str))
		if err == nil && pfx.Addr().Is6() {
			return true
		}
	}
	return false
}

var (
	tailscaleExcludeCIDRs = []string{
		"100.64.0.0/10",
		"fd7a:115c:a1e0::/48",
	}
	// privateVPNExcludeCIDRs 在开启 VPN 兼容时从 TUN 系统路由表排除 RFC1918 私网与链路本地段，防止抢走企业 VPN 网关路由。
	privateVPNExcludeCIDRs = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"fc00::/7",
		"fe80::/10",
	}
)

// applyTUNRouteExcludes 按 VPN 兼容开关与自定义排除网段更新 tun-in.route_exclude_address，确保企业 VPN 不被 TUN 劫持。
func applyTUNRouteExcludes(doc map[string]any, opts SynthOptions) {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return
	}
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if !ok || !isTUNInbound(obj) {
			continue
		}
		combined := make([]string, 0, len(tailscaleExcludeCIDRs)+len(privateVPNExcludeCIDRs)+len(opts.VPNExcludeCIDRs))
		seen := make(map[string]struct{})
		appendUnique := func(list []string) {
			for _, raw := range list {
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" {
					continue
				}
				if _, exists := seen[trimmed]; exists {
					continue
				}
				seen[trimmed] = struct{}{}
				combined = append(combined, trimmed)
			}
		}

		appendUnique(tailscaleExcludeCIDRs)
		if opts.VPNCompat {
			appendUnique(privateVPNExcludeCIDRs)
		}
		if normalized, err := normalizeVPNCIDRs(opts.VPNExcludeCIDRs); err == nil {
			appendUnique(normalized)
		} else {
			appendUnique(opts.VPNExcludeCIDRs)
		}
		obj["route_exclude_address"] = stringsToAnySlice(combined)
	}
}

func applyMITMConfig(doc map[string]any, cfg *MITMSynthConfig) {
	if cfg == nil {
		return
	}
	certPath := strings.TrimSpace(cfg.CertificatePath)
	keyPath := strings.TrimSpace(cfg.KeyPath)
	if certPath == "" || keyPath == "" {
		return
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = mitm.DefaultMaxBodyBytes
	}
	scopes := make([]map[string]any, 0, len(cfg.Scopes))
	for _, s := range cfg.Scopes {
		entry := map[string]any{
			"id": s.ID,
		}
		if len(s.Domain) > 0 {
			entry["domain"] = s.Domain
		}
		if len(s.DomainSuffix) > 0 {
			entry["domain_suffix"] = s.DomainSuffix
		}
		if len(s.ProcessName) > 0 {
			entry["process_name"] = s.ProcessName
		}
		if len(s.ProcessID) > 0 {
			entry["process_id"] = s.ProcessID
		}
		if len(s.ClientIP) > 0 {
			entry["client_ip"] = s.ClientIP
		}
		scopes = append(scopes, entry)
	}
	filters := make([]map[string]any, 0, len(cfg.Rewrites))
	for _, rw := range cfg.Rewrites {
		if !rw.Enabled {
			continue
		}
		when := map[string]any{
			"url_regex": rw.URLRegex,
		}
		if len(rw.Methods) > 0 {
			when["method"] = rw.Methods
		}
		f := map[string]any{
			"id":       rw.ID,
			"type":     rw.Type,
			"priority": rw.Priority,
			"when":     when,
		}
		if rw.Status != 0 {
			f["status"] = rw.Status
		}
		if rw.Target != "" {
			f["target"] = rw.Target
		}
		if rw.InsecureSkipVerify {
			f["insecure_skip_verify"] = true
		}
		if rw.MockBody != "" {
			f["mock_body"] = rw.MockBody
		}
		if rw.BodyPattern != "" {
			f["body_pattern"] = rw.BodyPattern
		}
		if rw.BodyReplacement != "" {
			f["body_replacement"] = rw.BodyReplacement
		}
		if len(rw.RequestSet) > 0 || len(rw.RequestRemove) > 0 {
			f["request"] = map[string]any{
				"set":    rw.RequestSet,
				"remove": rw.RequestRemove,
			}
		}
		if len(rw.ResponseSet) > 0 || len(rw.ResponseRemove) > 0 {
			f["response"] = map[string]any{
				"set":    rw.ResponseSet,
				"remove": rw.ResponseRemove,
			}
		}
		filters = append(filters, f)
	}
	// 由 Kite 控制面持有 <DataDir>/mitm.json，关闭内核 sidecar 持久化以免两套状态冲突。
	doc["mitm"] = map[string]any{
		"certificate_path": certPath,
		"key_path":         keyPath,
		"auto_generate":    false,
		"disable_persist":  true,
		"enabled":          cfg.Enabled,
		"max_body_bytes":   maxBody,
		"skip_media_body":  cfg.SkipMediaBody,
		"scope_restricted": cfg.ScopeRestricted,
		"scopes":           scopes,
		"filters":          filters,
	}
}

func findMixedInbound(doc map[string]any) map[string]any {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return nil
	}

	var firstMixed map[string]any
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if obj["tag"] == "mixed-in" {
			return obj
		}
		if firstMixed == nil && obj["type"] == "mixed" {
			firstMixed = obj
		}
	}
	return firstMixed
}

func isTUNInbound(obj map[string]any) bool {
	return obj["type"] == "tun" || obj["tag"] == "tun-in"
}

func cloneAnySlice(src []any) []any {
	dst := make([]any, len(src))
	copy(dst, src)
	return dst
}

func marshalConfig(doc map[string]any) ([]byte, error) {
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal profile json: %w", err)
	}
	encoded = append(encoded, '\n')
	return encoded, nil
}
