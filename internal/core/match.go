package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	defaultMatchPort    uint16 = 443
	defaultMatchNetwork        = N.NetworkTCP
	dnsLookupTimeout           = 3 * time.Second
	tunInboundTag              = "tun-in"
	mixedInboundTag            = "mixed-in"
)

// RouteMatchResult 描述单次实时路由匹配与 DNS 解析的诊断结果。
type RouteMatchResult struct {
	Target      string   `json:"target"`
	Host        string   `json:"host"`
	Port        uint16   `json:"port"`
	Network     string   `json:"network"`
	Mode        string   `json:"mode"`
	MatchedRule string   `json:"matched_rule"`
	Action      string   `json:"action"`
	Outbound    string   `json:"outbound"`
	Chain       []string `json:"chain"`
	ResolvedIPs []string `json:"resolved_ips"`
	DNSError    string   `json:"dns_error,omitempty"`
	ElapsedMs   int64    `json:"elapsed_ms"`
}

// MatchRoute 对运行中的 Router 与 DNSRouter 执行无副作用路由诊断，返回命中规则、完整策略链与解析结果。
func (m *Manager) MatchRoute(
	ctx context.Context,
	target string,
	port uint16,
	network string,
) (RouteMatchResult, error) {
	startedAt := time.Now()

	host, resolvedPort, err := parseMatchTarget(target, port)
	if err != nil {
		return RouteMatchResult{}, err
	}
	resolvedNetwork, err := normalizeMatchNetwork(network)
	if err != nil {
		return RouteMatchResult{}, err
	}

	m.mu.Lock()
	inst := m.instance
	coreCtx := m.coreCtx
	tunEnabled := m.tunEnabled
	m.mu.Unlock()

	if inst == nil {
		return RouteMatchResult{}, ErrNotRunning
	}

	inboundTag := mixedInboundTag
	if tunEnabled {
		inboundTag = tunInboundTag
	}

	mode := ""
	if clashSrv := service.FromContext[adapter.ClashServer](coreCtx); clashSrv != nil {
		mode = clashSrv.Mode()
	}

	meta := adapter.InboundContext{
		Inbound: inboundTag,
		Network: resolvedNetwork,
	}

	resolvedIPs := []string{}
	dnsErrMsg := ""
	if ipAddr, ipErr := netip.ParseAddr(host); ipErr == nil {
		meta.Destination = M.SocksaddrFrom(ipAddr, resolvedPort)
		meta.IPVersion = ipVersionOf(ipAddr)
	} else {
		meta.Domain = host
		meta.Destination = M.ParseSocksaddrHostPort(host, resolvedPort)

		dnsRouter := service.FromContext[adapter.DNSRouter](coreCtx)
		if dnsRouter != nil {
			lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
			addrs, lookupErr := dnsRouter.Lookup(lookupCtx, host, adapter.DNSQueryOptions{})
			cancel()

			if lookupErr != nil {
				dnsErrMsg = lookupErr.Error()
			} else if len(addrs) > 0 {
				resolvedIPs = make([]string, 0, len(addrs))
				for _, addr := range addrs {
					resolvedIPs = append(resolvedIPs, addr.String())
				}
				// 同时填充 DestinationAddresses 与 IPVersion，使 ip_cidr / geoip / ip_version 规则均能精确命中。
				meta.DestinationAddresses = addrs
				meta.IPVersion = ipVersionOf(addrs[0])
			}
		}
	}

	router := inst.Router()
	outMgr := inst.Outbound()
	matchedRule, actionType, matchedOutbound := evaluateRouterRules(router, outMgr, &meta)
	chain := expandOutboundChain(outMgr, matchedOutbound)

	finalOutbound := matchedOutbound
	if len(chain) > 0 {
		finalOutbound = chain[len(chain)-1]
	}

	elapsedMs := time.Since(startedAt).Milliseconds()
	return RouteMatchResult{
		Target:      strings.TrimSpace(target),
		Host:        host,
		Port:        resolvedPort,
		Network:     resolvedNetwork,
		Mode:        mode,
		MatchedRule: matchedRule,
		Action:      actionType,
		Outbound:    finalOutbound,
		Chain:       chain,
		ResolvedIPs: resolvedIPs,
		DNSError:    dnsErrMsg,
		ElapsedMs:   elapsedMs,
	}, nil
}

// evaluateRouterRules 按 sing-box 真实求值顺序遍历运行态规则，跳过非终止动作（sniff/resolve/route-options）并回落到 final。
func evaluateRouterRules(
	router adapter.Router,
	outMgr adapter.OutboundManager,
	meta *adapter.InboundContext,
) (string, string, string) {
	if router != nil {
		for _, rule := range router.Rules() {
			meta.ResetRuleCache()
			if !rule.Match(meta) {
				continue
			}

			action := rule.Action()
			if action == nil {
				continue
			}

			switch act := action.(type) {
			case *R.RuleActionRoute:
				return formatRuleLabel(rule), act.Type(), act.Outbound
			case *R.RuleActionBypass:
				if act.Outbound == "" {
					continue
				}
				return formatRuleLabel(rule), act.Type(), act.Outbound
			case *R.RuleActionDirect:
				return formatRuleLabel(rule), act.Type(), C.TypeDirect
			case *R.RuleActionReject:
				return formatRuleLabel(rule), act.Type(), ""
			case *R.RuleActionHijackDNS:
				return formatRuleLabel(rule), act.Type(), ""
			}
		}
	}

	defaultTag := ""
	if outMgr != nil {
		if def := outMgr.Default(); def != nil {
			defaultTag = def.Tag()
		}
	}
	return finalRuleLabel, C.RuleActionTypeRoute, defaultTag
}

// expandOutboundChain 从命中的策略组标签向下逐层展开 Now() 至叶子节点，同时防御配置环路。
func expandOutboundChain(outMgr adapter.OutboundManager, startTag string) []string {
	if startTag == "" {
		return []string{}
	}

	chain := make([]string, 0, 4)
	visited := make(map[string]struct{}, 4)
	cur := startTag

	for cur != "" {
		if _, dup := visited[cur]; dup {
			break
		}
		visited[cur] = struct{}{}
		chain = append(chain, cur)

		if outMgr == nil {
			break
		}
		out, loaded := outMgr.Outbound(cur)
		if !loaded {
			break
		}
		grp, ok := out.(adapter.OutboundGroup)
		if !ok {
			break
		}
		cur = grp.Now()
	}
	return chain
}

func formatRuleLabel(rule adapter.Rule) string {
	desc := rule.String()
	action := rule.Action()
	if desc == "" {
		if action != nil {
			return action.String()
		}
		return finalRuleLabel
	}
	return F.ToString(desc, " => ", action)
}

func ipVersionOf(addr netip.Addr) uint8 {
	if addr.Is4() {
		return 4
	}
	if addr.Is6() {
		return 6
	}
	return 0
}

// parseMatchTarget 剥离可选 URL 协议头与路径，解析域名/IPv4/IPv6 与端口并补齐默认端口 443。
func parseMatchTarget(rawTarget string, fallbackPort uint16) (string, uint16, error) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return "", 0, fmt.Errorf("empty target: %w", ErrInvalidTarget)
	}

	cleaned := trimmed
	lower := strings.ToLower(cleaned)
	switch {
	case strings.HasPrefix(lower, "http://"):
		cleaned = cleaned[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		cleaned = cleaned[len("https://"):]
	case strings.Contains(cleaned, "://"):
		return "", 0, fmt.Errorf("unsupported scheme in %q: %w", rawTarget, ErrInvalidTarget)
	}

	// 仅保留 authority 部分，剥离路径、查询串与片段。
	if cutIdx := strings.IndexAny(cleaned, "/?#"); cutIdx >= 0 {
		cleaned = cleaned[:cutIdx]
	}
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return "", 0, fmt.Errorf("missing host in %q: %w", rawTarget, ErrInvalidTarget)
	}

	resolvedPort := fallbackPort
	if resolvedPort == 0 {
		resolvedPort = defaultMatchPort
	}

	// 纯 IP（含无方括号的裸 IPv6 地址）直接返回，避免被 net.SplitHostPort 误判冒号。
	if ipAddr, err := netip.ParseAddr(cleaned); err == nil {
		return ipAddr.String(), resolvedPort, nil
	}

	// 方括号包裹但未带端口的 IPv6（如 [::1]）。
	if strings.HasPrefix(cleaned, "[") && strings.HasSuffix(cleaned, "]") {
		inner := cleaned[1 : len(cleaned)-1]
		ipAddr, err := netip.ParseAddr(inner)
		if err != nil {
			return "", 0, fmt.Errorf("invalid ipv6 host %q: %w", rawTarget, ErrInvalidTarget)
		}
		return ipAddr.String(), resolvedPort, nil
	}

	host := cleaned
	if strings.Contains(cleaned, ":") {
		splitHost, portStr, err := net.SplitHostPort(cleaned)
		if err != nil {
			return "", 0, fmt.Errorf("parse host and port %q: %w", rawTarget, ErrInvalidTarget)
		}
		parsedPort, err := parsePortNumber(portStr)
		if err != nil {
			return "", 0, err
		}
		host = splitHost
		resolvedPort = parsedPort
	}

	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", 0, fmt.Errorf("empty host in %q: %w", rawTarget, ErrInvalidTarget)
	}
	if ipAddr, err := netip.ParseAddr(host); err == nil {
		return ipAddr.String(), resolvedPort, nil
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return "", 0, fmt.Errorf("invalid host %q: %w", rawTarget, ErrInvalidTarget)
	}
	return strings.ToLower(host), resolvedPort, nil
}

func parsePortNumber(portStr string) (uint16, error) {
	num, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || num == 0 {
		return 0, fmt.Errorf("invalid port %q: %w", portStr, ErrInvalidTarget)
	}
	return uint16(num), nil
}

func normalizeMatchNetwork(network string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(network))
	if trimmed == "" {
		return defaultMatchNetwork, nil
	}
	if trimmed != N.NetworkTCP && trimmed != N.NetworkUDP {
		return "", fmt.Errorf("unsupported network %q: %w", network, ErrInvalidTarget)
	}
	return trimmed, nil
}
