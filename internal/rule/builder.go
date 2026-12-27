package rule

import (
	"cmp"
	"slices"
	"strings"
)

// CustomRuleSetRef 描述用户在路由阶段引用的自定义规则集及其动作映射。
type CustomRuleSetRef struct {
	Tag    string `json:"tag"`
	Action string `json:"action"`
}

// BuildOptions 提供生成 sing-box 1.14+ route 对象所需的运行环境与规则集输入。
type BuildOptions struct {
	Platform           string
	TUNEnabled         bool
	VPNCompat          bool
	VPNInternalDomains []string
	VPNBypassProcesses []string
	ResolveStrategy    string
	Config             Config
	RuleSets           []map[string]any
	CustomRuleSetRefs  []CustomRuleSetRef
}

// RequiredBuiltinRuleSets 返回当前预设配置所需的内置规则集标签列表，避免下载无用规则集。
func RequiredBuiltinRuleSets(cfg Config) []string {
	tags := make([]string, 0, 3)
	if cfg.Presets.CNDirect {
		tags = append(tags, RuleSetGeoIPCN, RuleSetGeoSiteCN)
	}
	if cfg.Presets.AdBlock {
		tags = append(tags, RuleSetAdBlock)
	}
	return tags
}

// BuildRoute 按经过实战验证的优先级顺序生成 sing-box 1.14+ route 配置对象。
func BuildRoute(opts BuildOptions) map[string]any {
	cfg := opts.Config.Normalize()
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))
	rules := make([]map[string]any, 0, 20+len(cfg.CustomRules)+len(opts.CustomRuleSetRefs))

	// 1. TUN 流量先做协议嗅探，使后续基于域名和协议的规则对透明代理生效。
	if opts.TUNEnabled {
		rules = append(rules, map[string]any{
			"inbound": "tun-in",
			"action":  "sniff",
			"timeout": "1s",
		})
	}

	// 2. 劫持明文 DNS 流量交由 sing-box 内置分流 DNS 引擎处理。
	rules = append(rules, map[string]any{
		"protocol": "dns",
		"action":   "hijack-dns",
	})

	// 3. Clash 出站模式（Direct / Global）优先覆盖常规分流。
	rules = append(rules,
		map[string]any{
			"clash_mode": "direct",
			"outbound":   OutboundDirect,
		},
		map[string]any{
			"clash_mode": "global",
			"outbound":   OutboundProxy,
		},
	)

	// 4. 用户自定义规则拥有最高业务优先级，可覆写任何内置预设。
	for _, cr := range cfg.CustomRules {
		if !cr.Enabled {
			continue
		}
		entry := buildCustomRuleEntry(cr)
		if entry != nil {
			rules = append(rules, entry)
		}
	}

	// 5. 私有网络、Tailscale、SSH 与本机地址直连，避免局域网与组网流量误入代理环路。
	if cfg.Presets.PrivateDirect {
		rules = append(rules, buildPrivateDirectRules(platform)...)
	}

	// 5.5 企业 VPN 进程与内网域名后缀直连放行，避免其公网控制面或内网域名被代理劫持。
	rules = append(rules, buildVPNCompatRules(platform, opts)...)

	// 6. 可选拦截 QUIC（UDP/443），促使浏览器回退到代理链路更稳定的 TCP/HTTPS，但不强制放行其余 UDP。
	if cfg.Presets.BlockQUIC {
		rules = append(rules, rejectRule(map[string]any{
			"network": "udp",
			"port":    443,
		}))
	}

	// 7. 内置广告拦截规则集。
	if cfg.Presets.AdBlock {
		rules = append(rules, rejectRule(map[string]any{
			"rule_set": []string{RuleSetAdBlock},
		}))
	}

	// 8. 用户自定义规则集按声明顺序映射至对应出站或拒绝动作。
	for _, ref := range opts.CustomRuleSetRefs {
		tag := strings.TrimSpace(ref.Tag)
		if tag == "" {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(ref.Action))
		entry := applyAction(map[string]any{
			"rule_set": []string{tag},
		}, action)
		if entry != nil {
			rules = append(rules, entry)
		}
	}

	// 9. 精选 AI 与开发者服务强制走代理出站（优先于 geosite-cn/geoip-cn，避免部分 Google/Cloud 服务被误判直连）。
	if cfg.Presets.AIProxy {
		rules = append(rules, map[string]any{
			"domain_suffix": slices.Clone(aiProxySuffixes),
			"outbound":      OutboundProxy,
		})
	}

	// 10. 中国大陆域名、IP 段及常见国内云厂商后缀直连。
	if cfg.Presets.CNDirect {
		rules = append(rules,
			map[string]any{
				"domain_suffix": slices.Clone(cnDirectSuffixes),
				"outbound":      OutboundDirect,
			},
			map[string]any{
				"rule_set": []string{RuleSetGeoSiteCN, RuleSetGeoIPCN},
				"outbound": OutboundDirect,
			},
		)
	}

	// 11. TUN 兜底解析跟随 DNS 策略（默认 ipv4_only，开启优先 IPv6 时切为 prefer_ipv6），减少双栈抖动与黑洞。
	if opts.TUNEnabled {
		strategy := cmp.Or(strings.ToLower(strings.TrimSpace(opts.ResolveStrategy)), "ipv4_only")
		rules = append(rules, map[string]any{
			"inbound":  "tun-in",
			"action":   "resolve",
			"strategy": strategy,
		})
	}

	route := map[string]any{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dial-dns",
		"rules":                   rules,
		"final":                   OutboundProxy,
	}
	if len(opts.RuleSets) > 0 {
		route["rule_set"] = opts.RuleSets
	}
	return route
}

func buildPrivateDirectRules(platform string) []map[string]any {
	rules := []map[string]any{
		{
			"network":  "icmp",
			"outbound": OutboundDirect,
		},
	}

	if procs := tailscaleProcessNames(platform); len(procs) > 0 {
		rules = append(rules, map[string]any{
			"process_name": procs,
			"outbound":     OutboundDirect,
		})
	}

	rules = append(rules,
		map[string]any{
			"domain_suffix": slices.Clone(tailscaleSuffixes),
			"outbound":      OutboundDirect,
		},
		map[string]any{
			"network":  "tcp",
			"port":     22,
			"outbound": OutboundDirect,
		},
	)

	// Windows Delivery Optimization (TCP/7680) 在 TUN 下易产生大量无效连接，按平台显式拒绝。
	if platform == "windows" {
		rules = append(rules, rejectRule(map[string]any{
			"network": "tcp",
			"port":    7680,
		}))
	}

	rules = append(rules,
		map[string]any{
			"ip_is_private": true,
			"outbound":      OutboundDirect,
		},
		map[string]any{
			"domain_suffix": slices.Clone(privateDirectSuffixes),
			"outbound":      OutboundDirect,
		},
		map[string]any{
			"ip_cidr":  slices.Clone(privateDirectCIDRs),
			"outbound": OutboundDirect,
		},
	)
	return rules
}

func tailscaleProcessNames(platform string) []string {
	switch platform {
	case "windows":
		return []string{"tailscaled.exe", "tailscale.exe", "tailscale-ipn.exe"}
	case "darwin":
		return []string{"tailscaled", "tailscale", "Tailscale", "IPNExtension"}
	case "linux":
		return []string{"tailscaled", "tailscale"}
	default:
		return []string{"tailscaled", "tailscale"}
	}
}

func enterpriseVPNProcessNames(platform string) []string {
	switch platform {
	case "windows":
		return []string{
			"SdpServ.exe",
			"SdpAgent.exe",
			"eTrust.exe",
			"SangforCSClient.exe",
			"SangforPromoteService.exe",
			"EasyConnect.exe",
			"vpnagent.exe",
			"vpnui.exe",
			"PanGPA.exe",
			"PanGPS.exe",
			"openvpn.exe",
			"wireguard.exe",
		}
	case "darwin":
		return []string{
			"SdpServ",
			"eTrust",
			"SangforUD",
			"EasyConnect",
			"vpnagentd",
			"acvpnagent",
			"PanGPS",
			"GlobalProtect",
			"openvpn",
			"wireguard-go",
		}
	case "linux":
		return []string{
			"openvpn",
			"vpnagentd",
			"PanGPS",
			"charon",
			"strongswan",
		}
	default:
		return nil
	}
}

func buildVPNCompatRules(platform string, opts BuildOptions) []map[string]any {
	var rules []map[string]any

	var procs []string
	seenProc := make(map[string]struct{})
	appendProc := func(list []string) {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, ok := seenProc[trimmed]; ok {
				continue
			}
			seenProc[trimmed] = struct{}{}
			procs = append(procs, trimmed)
		}
	}
	if opts.VPNCompat {
		appendProc(enterpriseVPNProcessNames(platform))
	}
	appendProc(opts.VPNBypassProcesses)
	if len(procs) > 0 {
		rules = append(rules, map[string]any{
			"process_name": procs,
			"outbound":     OutboundDirect,
		})
	}

	var domains []string
	seenDom := make(map[string]struct{})
	for _, raw := range opts.VPNInternalDomains {
		trimmed := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if trimmed == "" {
			continue
		}
		if _, ok := seenDom[trimmed]; ok {
			continue
		}
		seenDom[trimmed] = struct{}{}
		domains = append(domains, trimmed)
	}
	if len(domains) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": domains,
			"outbound":      OutboundDirect,
		})
	}
	return rules
}

func buildCustomRuleEntry(cr CustomRule) map[string]any {
	if cr.Value == "" || !isValidMatchType(cr.MatchType) {
		return nil
	}
	base := map[string]any{
		cr.MatchType: []string{cr.Value},
	}
	return applyAction(base, cr.Action)
}

func applyAction(rule map[string]any, action string) map[string]any {
	switch action {
	case ActionProxy:
		rule["outbound"] = OutboundProxy
		return rule
	case ActionDirect:
		rule["outbound"] = OutboundDirect
		return rule
	case ActionReject:
		return rejectRule(rule)
	default:
		return nil
	}
}

func rejectRule(rule map[string]any) map[string]any {
	rule["action"] = "reject"
	rule["method"] = "default"
	rule["no_drop"] = false
	return rule
}
