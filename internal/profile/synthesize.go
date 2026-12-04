package profile

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
)

const defaultCacheFileName = "cache.db"

//go:embed templates/macos-tun.json templates/windows-tun.json
var templateFS embed.FS

var (
	// ErrUnsupportedPlatform 表示目标平台不在内置模板支持列表内（仅支持 darwin/windows）。
	ErrUnsupportedPlatform = errors.New("unsupported platform")
	// ErrEmptyNodes 表示模板合成缺少可用出站节点，禁止产出空节点骨架。
	ErrEmptyNodes = errors.New("no outbound nodes provided")
	// ErrInvalidConfig 表示原生配置或节点数据不符合 sing-box JSON 结构要求。
	ErrInvalidConfig = errors.New("invalid profile config")
)

// SynthOptions 定义 Profile 合成输入，隔离平台模板、本地覆盖设置与订阅节点来源。
type SynthOptions struct {
	// Platform 指定目标操作系统模板（"darwin" 或 "windows"）。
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

	if !opts.TUNEnabled {
		stripTUNInbound(doc)
	}
	applyLocalOverrides(doc, opts)

	return marshalConfig(doc)
}

func synthesizeNative(opts SynthOptions) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(opts.NativeConfig, &doc); err != nil || doc == nil {
		return nil, fmt.Errorf("parse native config: %w", ErrInvalidConfig)
	}

	if _, ok := doc["outbounds"].([]any); !ok {
		return nil, fmt.Errorf("native config missing outbounds: %w", ErrInvalidConfig)
	}

	if !opts.TUNEnabled {
		stripTUNInbound(doc)
	} else {
		ensureNativeTUNInbound(doc)
	}
	applyLocalOverrides(doc, opts)

	return marshalConfig(doc)
}

func loadTemplateBytes(platform string) ([]byte, error) {
	normalized := strings.ToLower(strings.TrimSpace(platform))
	var path string
	switch normalized {
	case "darwin":
		path = "templates/macos-tun.json"
	case "windows":
		path = "templates/windows-tun.json"
	default:
		return nil, fmt.Errorf("load template for platform %q: %w", platform, ErrUnsupportedPlatform)
	}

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

func ensureNativeTUNInbound(doc map[string]any) {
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
		"address":               []any{"198.18.0.1/30"},
		"auto_route":            true,
		"strict_route":          false,
		"stack":                 "mixed",
		"route_exclude_address": []any{"100.64.0.0/10", "fd7a:115c:a1e0::/48"},
	}
	doc["inbounds"] = append(inbounds, defaultTUN)
}

// applyLocalOverrides 确保客户端本地设置（系统代理、局域网共享、混合端口与默认路由模式）始终优先覆盖订阅配置中的默认值。
func applyLocalOverrides(doc map[string]any, opts SynthOptions) {
	if mixed := findMixedInbound(doc); mixed != nil {
		mixed["set_system_proxy"] = opts.SystemProxyEnabled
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
