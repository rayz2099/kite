package dns

import (
	"cmp"
	"slices"
	"strings"
)

const (
	detourURLTest = "url-test-out"

	cacheCapacity = 65536
)

var (
	tailscaleControlSuffixes = []string{
		"tailscale.com",
		"tailscale.io",
	}

	privateLocalSuffixes = []string{
		"ts.net",
		"localhost",
		"local",
		"internal",
		"lan",
	}

	reverseDNSSuffixes = []string{
		"in-addr.arpa",
		"ip6.arpa",
	}

	cnDirectSuffixes = []string{
		"cn",
		"aliyun.com",
		"codeup.aliyun.com",
		"huaweicloud.com",
		"myhuaweicloud.com",
	}
)

// CustomDomainRule 描述从路由自定义规则同步至分流 DNS 的域名解析覆盖项。
type CustomDomainRule struct {
	MatchType string
	Value     string
	Server    string
}

// BuildOptions 提供生成 sing-box 1.14+ dns 对象所需的配置与分流联动开关。
type BuildOptions struct {
	Config                 Config
	CNDirect               bool
	AIProxy                bool
	PrivateDirect          bool
	AIProxySuffixes        []string
	InternalDomainSuffixes []string
	CustomDomainRules      []CustomDomainRule
}

// BuildDNS 生成兼容 sing-box 1.14+ 的分流 DNS 配置，规避已废弃字段与代理拨号引导死锁。
func BuildDNS(opts BuildOptions) map[string]any {
	cfg := opts.Config.Normalize()

	servers := []map[string]any{
		{
			"tag":  ServerTagSystem,
			"type": "local",
		},
		buildDialDNSServer(),
		buildUpstreamServer(ServerTagDirect, cfg.DirectServer, ""),
		buildUpstreamServer(ServerTagRemote, cfg.RemoteServer, detourURLTest),
	}

	hostDomains, hostPredefined := buildHostsPredefined(cfg.Hosts)
	if len(hostDomains) > 0 {
		servers = append(servers, map[string]any{
			"tag":        ServerTagHosts,
			"type":       "hosts",
			"predefined": hostPredefined,
		})
	}

	rules := make([]map[string]any, 0, 10)

	// 1. 用户静态 Hosts 拥有最高解析优先级。
	if len(hostDomains) > 0 {
		rules = append(rules, map[string]any{
			"domain": hostDomains,
			"server": ServerTagHosts,
		})
	}

	// 2. 拦截 mDNS/DNS-SD 探测查询，避免大量无效查询穿透到上游。
	rules = append(rules, map[string]any{
		"domain_keyword": []string{"_dns-sd._udp"},
		"action":         "predefined",
		"rcode":          "NXDOMAIN",
	})

	// 3. 本机、局域网与 Tailscale 域名走直连或系统 DNS。
	if opts.PrivateDirect {
		rules = append(rules,
			map[string]any{
				"domain_suffix": slices.Clone(tailscaleControlSuffixes),
				"server":        ServerTagDirect,
			},
			map[string]any{
				"domain_suffix": slices.Clone(privateLocalSuffixes),
				"server":        ServerTagSystem,
			},
			map[string]any{
				"query_type":    []string{"PTR", "SRV"},
				"domain_suffix": slices.Clone(reverseDNSSuffixes),
				"server":        ServerTagSystem,
			},
		)
	}

	// 3.5 企业内网域名后缀强制走系统 DNS，保障通过企业 VPN 隧道下发的内部 DNS 解析。
	if len(opts.InternalDomainSuffixes) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": slices.Clone(opts.InternalDomainSuffixes),
			"server":        ServerTagSystem,
		})
	}

	// 4. Clash 模式显式切分直连与全局解析上游。
	rules = append(rules,
		map[string]any{
			"clash_mode": "direct",
			"server":     ServerTagDirect,
		},
		map[string]any{
			"clash_mode": "global",
			"server":     ServerTagRemote,
		},
	)

	// 4.5 用户自定义域名规则同步覆盖 DNS 上游，防止直连/代理分流与 DNS 解析出口不一致。
	for _, cr := range opts.CustomDomainRules {
		matchType := strings.ToLower(strings.TrimSpace(cr.MatchType))
		val := strings.TrimSpace(cr.Value)
		server := strings.TrimSpace(cr.Server)
		if val == "" || server == "" {
			continue
		}
		switch matchType {
		case "domain", "domain_suffix", "domain_keyword":
			rules = append(rules, map[string]any{
				matchType: []string{val},
				"server":  server,
			})
		}
	}

	// 5. 国内云厂商及 .cn 后缀优先走直连 DNS。
	if opts.CNDirect {
		rules = append(rules, map[string]any{
			"domain_suffix": slices.Clone(cnDirectSuffixes),
			"server":        ServerTagDirect,
		})
	}

	// 6. AI 与开发者域名走远端无污染 DNS，防止国内解析返回污染或不可达地址。
	if opts.AIProxy && len(opts.AIProxySuffixes) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": slices.Clone(opts.AIProxySuffixes),
			"server":        ServerTagRemote,
		})
	}

	// 7. 中国大陆域名规则集走直连 DNS（sing-box 1.14+ 禁止在 DNS 规则中引用 geoip-cn）。
	if opts.CNDirect {
		rules = append(rules, map[string]any{
			"rule_set": []string{"geosite-cn"},
			"server":   ServerTagDirect,
		})
	}

	strategy := cmp.Or(cfg.Strategy, StrategyPreferIPv4)

	return map[string]any{
		"servers":        servers,
		"rules":          rules,
		"final":          ServerTagRemote,
		"strategy":       strategy,
		"disable_cache":  false,
		"disable_expire": false,
		"cache_capacity": cacheCapacity,
	}
}

// buildDialDNSServer 构造固定直连 IP 的 DoH 引导服务器，防止代理节点域名解析陷入循环依赖。
// sing-box 1.12+ 在省略 detour 时默认直接拨号，若显式指向空的 direct 出站会在启动阶段报错。
func buildDialDNSServer() map[string]any {
	return map[string]any{
		"tag":         ServerTagDial,
		"type":        "https",
		"server":      "1.12.12.12",
		"server_port": 443,
		"path":        "/dns-query",
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "doh.pub",
		},
	}
}

func buildUpstreamServer(tag, rawServer, detour string) map[string]any {
	defaultAddr := DefaultDirectServer
	if tag == ServerTagRemote {
		defaultAddr = DefaultRemoteServer
	}
	target := cmp.Or(strings.TrimSpace(rawServer), defaultAddr)
	spec, err := parseServerSpec(target)
	if err != nil {
		srv := map[string]any{
			"tag":    tag,
			"type":   "udp",
			"server": target,
		}
		if detour != "" {
			srv["detour"] = detour
		}
		return srv
	}

	if spec.kind == "udp" {
		srv := map[string]any{
			"tag":         tag,
			"type":        "udp",
			"server":      spec.host,
			"server_port": int(spec.port),
		}
		if detour != "" {
			srv["detour"] = detour
		}
		return srv
	}

	serverHost := spec.host
	needsDomainResolver := false
	if !spec.isIP {
		if bootstrapIP, ok := wellKnownDoHBootstrapIPs[spec.host]; ok {
			serverHost = bootstrapIP
		} else {
			needsDomainResolver = true
		}
	}

	tlsCfg := map[string]any{
		"enabled": true,
	}
	if spec.serverName != "" {
		tlsCfg["server_name"] = spec.serverName
	}

	srv := map[string]any{
		"tag":         tag,
		"type":        "https",
		"server":      serverHost,
		"server_port": int(spec.port),
		"path":        spec.path,
		"tls":         tlsCfg,
	}
	if detour != "" {
		srv["detour"] = detour
	}
	if needsDomainResolver {
		srv["domain_resolver"] = ServerTagDial
	}
	return srv
}

func buildHostsPredefined(entries []HostEntry) ([]string, map[string][]string) {
	if len(entries) == 0 {
		return nil, nil
	}

	predefined := make(map[string][]string, len(entries))
	domains := make([]string, 0, len(entries))
	for _, entry := range entries {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry.Domain)), ".")
		ip := strings.TrimSpace(entry.IP)
		if domain == "" || ip == "" {
			continue
		}
		if _, exists := predefined[domain]; !exists {
			domains = append(domains, domain)
		}
		if !slices.Contains(predefined[domain], ip) {
			predefined[domain] = append(predefined[domain], ip)
		}
	}
	slices.Sort(domains)
	return domains, predefined
}
