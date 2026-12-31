package router

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/rule"
)

const (
	fakeIPv4Range = "198.18.0.0/15"
	fakeIPTag     = "fakeip-dns"
	dnsInTag      = "dns-in"
	tproxyInTag   = "tproxy-in"
	redirectInTag = "redirect-in"
	dnsCacheCap   = 2048
	urlTestIntv   = "10m"
)

// SynthesizeConfig 基于订阅原始载荷（原生 sing-box JSON 或最小出站集 kite.json）合成路由器高性能 TPROXY+FakeIP 配置。
func SynthesizeConfig(rawSub []byte, cfg Config) ([]byte, error) {
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}

	rc := rule.DefaultConfig()
	for i, suffix := range norm.DirectDomainSuffixes {
		// 复用内置自定义规则同步写入 route(direct-out) 与 dns(direct-dns)，避免内网域名误入 FakeIP/代理。
		rc.CustomRules = append(rc.CustomRules, rule.CustomRule{
			ID:        fmt.Sprintf("router-direct-%d", i),
			Enabled:   true,
			MatchType: rule.MatchDomainSuffix,
			Value:     suffix,
			Action:    rule.ActionDirect,
		})
	}
	dc := dns.DefaultConfig()
	// 路由器采用纯 IPv4 策略，避免双栈 AAAA 泄漏绕过 IPv4 TPROXY/REDIRECT。
	dc.Strategy = dns.StrategyIPv4Only

	baseCfg, err := profile.Synthesize(profile.SynthOptions{
		Platform:     "linux",
		TUNEnabled:   false,
		AllowLAN:     true,
		MixedPort:    norm.MixedPort,
		Mode:         norm.Mode,
		DataDir:      norm.DataDir,
		NativeConfig: rawSub,
		UseKiteRules: true,
		RuleConfig:   &rc,
		DNSConfig:    &dc,
		MITM:         nil,
	})
	if err != nil {
		return nil, fmt.Errorf("synthesize base router config: %w", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(baseCfg, &doc); err != nil {
		return nil, fmt.Errorf("decode base router config: %w", err)
	}

	applyRouterLog(doc, norm.LogLevel)
	injectRouterInbounds(doc, norm)
	applyRouterOutbounds(doc)
	applyRouterRoute(doc, norm)
	applyRouterDNS(doc, norm)
	applyRouterCache(doc, norm)

	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal router config: %w", err)
	}
	return out, nil
}

func applyRouterLog(doc map[string]any, level string) {
	lvl := strings.ToLower(strings.TrimSpace(level))
	switch lvl {
	case "debug", "info", "warn", "error":
	default:
		lvl = "warn"
	}
	doc["log"] = map[string]any{
		"disabled":  false,
		"level":     lvl,
		"timestamp": true,
	}
}

func injectRouterInbounds(doc map[string]any, cfg Config) {
	inbounds, _ := doc["inbounds"].([]any)
	filtered := make([]any, 0, len(inbounds)+2)
	for _, item := range inbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := obj["tag"].(string)
		inType, _ := obj["type"].(string)
		if tag == tproxyInTag || tag == redirectInTag || tag == dnsInTag || inType == "tproxy" || inType == "redirect" || inType == "tun" {
			continue
		}
		filtered = append(filtered, obj)
	}

	transparentIn := map[string]any{
		"type":        "tproxy",
		"tag":         tproxyInTag,
		"listen":      "127.0.0.1",
		"listen_port": cfg.TProxyPort,
	}
	if cfg.ProxyMode == ProxyModeRedirect {
		// REDIRECT 会将目标 IP 改写为入站接口地址而非回环，故必须监听 0.0.0.0；
		// 仅由 nat PREROUTING -i <lanIface> 引流，不暴露给外部接口。
		transparentIn = map[string]any{
			"type":        "redirect",
			"tag":         redirectInTag,
			"listen":      "0.0.0.0",
			"listen_port": cfg.TProxyPort,
		}
	}

	dnsInListen := "127.0.0.1"
	if cfg.ProxyMode == ProxyModeRedirect && cfg.HijackDNS {
		// AP 透明劫持会将外部 53 端口 REDIRECT 为入站接口地址而非回环，故 dns-in 需监听 0.0.0.0。
		dnsInListen = "0.0.0.0"
	}

	filtered = append(filtered,
		transparentIn,
		map[string]any{
			"type":        "direct",
			"tag":         dnsInTag,
			"listen":      dnsInListen,
			"listen_port": cfg.DNSPort,
		},
	)
	doc["inbounds"] = filtered
}

func applyRouterOutbounds(doc map[string]any) {
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return
	}
	// 拉长 urltest 自动探测间隔至 10m，避免 48 节点高频并发 TLS 握手引发路由器 GC 尖刺。
	for _, item := range outbounds {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if obj["type"] == "urltest" {
			obj["interval"] = urlTestIntv
		}
	}
}

func applyRouterRoute(doc map[string]any, cfg Config) {
	dataDir := cfg.DataDir
	route, ok := doc["route"].(map[string]any)
	if !ok || route == nil {
		route = map[string]any{}
		doc["route"] = route
	}

	// 所有由 sing-box 自身发起的出站连接均打上 0xff 标记，配合 iptables 首条规则放行避免死循环。
	route["default_mark"] = DefaultFWMark
	route["auto_detect_interface"] = true

	// 国内直连环境下 raw.githubusercontent.com 常被 reset：
	// 若本地 rules 目录已预置 .srs 则直接走 local 加速启动，否则远程更新改走 proxy-out。
	if ruleSets, ok := route["rule_set"].([]any); ok {
		for _, item := range ruleSets {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := obj["tag"].(string)
			if dataDir != "" && tag != "" {
				localPath := filepath.Join(dataDir, "rules", tag+".srs")
				if _, err := os.Stat(localPath); err == nil {
					obj["type"] = "local"
					obj["format"] = "binary"
					obj["path"] = localPath
					delete(obj, "url")
					delete(obj, "download_detour")
					delete(obj, "update_interval")
					continue
				}
			}
			if obj["type"] == "remote" {
				obj["download_detour"] = "proxy-out"
			}
		}
	}

	inTag := tproxyInTag
	if cfg.ProxyMode == ProxyModeRedirect {
		inTag = redirectInTag
	}
	rules, _ := route["rules"].([]any)
	newRules := make([]any, 0, len(rules)+3)
	// 先劫持 dns-in，再做协议嗅探以使 FakeIP/透明代理连接准确命中域名规则。
	newRules = append(newRules,
		map[string]any{
			"inbound": []any{dnsInTag},
			"action":  "hijack-dns",
		},
		map[string]any{
			"inbound": []any{inTag},
			"action":  "sniff",
		},
	)
	for _, item := range rules {
		obj, ok := item.(map[string]any)
		if ok {
			if action, _ := obj["action"].(string); action == "hijack-dns" {
				// 避免与前置 dns-in 规则重复。
				continue
			}
		}
		newRules = append(newRules, item)
	}
	route["rules"] = newRules
}

func applyRouterDNS(doc map[string]any, cfg Config) {
	dnsObj, ok := doc["dns"].(map[string]any)
	if !ok || dnsObj == nil {
		dnsObj = map[string]any{}
		doc["dns"] = dnsObj
	}

	// 限制 DNS 缓存容量以适配路由器 481 MB 总内存约束。
	dnsObj["cache_capacity"] = dnsCacheCap
	dnsObj["strategy"] = dns.StrategyIPv4Only
	dnsObj["independent_cache"] = true

	servers, _ := dnsObj["servers"].([]any)
	filteredServers := make([]any, 0, len(servers)+1)
	for _, item := range servers {
		obj, ok := item.(map[string]any)
		if ok {
			if tag, _ := obj["tag"].(string); tag == fakeIPTag {
				continue
			}
		}
		filteredServers = append(filteredServers, item)
	}

	useFakeIP := cfg.UseFakeIP()
	if useFakeIP {
		// 仅分配 IPv4 FakeIP 段，杜绝 IPv6 FakeIP 与公网 IPv6 直连抢占。
		filteredServers = append(filteredServers, map[string]any{
			"tag":         fakeIPTag,
			"type":        "fakeip",
			"inet4_range": fakeIPv4Range,
		})
	}
	dnsObj["servers"] = filteredServers

	rules, _ := dnsObj["rules"].([]any)
	newRules := make([]any, 0, len(rules)+3)
	// 单标签裸主机名（如 scp002）始终交由系统 DNS 解析，防止被 FakeIP 或远端 DoH 劫持。
	newRules = append(newRules, map[string]any{
		"domain_regex": []any{"^[^.]+$"},
		"server":       dns.ServerTagSystem,
	})
	newRules = append(newRules, rules...)
	// 屏蔽代理目标 AAAA 防 IPv6 泄漏；仅在启用 FakeIP 时兜底返回 IPv4 FakeIP。
	newRules = append(newRules, map[string]any{
		"query_type": []any{"AAAA"},
		"action":     "predefined",
		"rcode":      "NOERROR",
	})
	if useFakeIP {
		newRules = append(newRules, map[string]any{
			"query_type": []any{"A"},
			"server":     fakeIPTag,
		})
	}
	dnsObj["rules"] = newRules
}

func applyRouterCache(doc map[string]any, cfg Config) {
	exp, ok := doc["experimental"].(map[string]any)
	if !ok || exp == nil {
		exp = map[string]any{}
		doc["experimental"] = exp
	}
	cacheFile, ok := exp["cache_file"].(map[string]any)
	if !ok || cacheFile == nil {
		cacheFile = map[string]any{}
		exp["cache_file"] = cacheFile
	}
	cacheFile["enabled"] = true
	// 仅在启用 FakeIP 时持久化映射，避免 redirect 模式下写入无用 FakeIP 状态。
	cacheFile["store_fakeip"] = cfg.UseFakeIP()
	if cfg.DataDir != "" {
		cacheFile["path"] = cfg.DataDir + "/cache.db"
	}
}
