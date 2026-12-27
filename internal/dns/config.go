package dns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	// DefaultDirectServer 是国内直连 DNS 的默认 DoH 上游。
	DefaultDirectServer = "https://doh.pub/dns-query"
	// DefaultRemoteServer 是代理远端 DNS 的默认 DoH 上游。
	DefaultRemoteServer = "https://dns.google/dns-query"

	// StrategyPreferIPv4 优先返回 IPv4 记录，兼顾双栈可用性。
	StrategyPreferIPv4 = "prefer_ipv4"
	// StrategyIPv4Only 仅解析 IPv4 记录，避免异常 IPv6 环境引发超时。
	StrategyIPv4Only = "ipv4_only"
	// StrategyPreferIPv6 优先返回 IPv6 记录。
	StrategyPreferIPv6 = "prefer_ipv6"

	// ServerTagSystem 是本机系统 DNS 服务器标签。
	ServerTagSystem = "system-dns"
	// ServerTagDial 是专供代理节点域名引导解析的独立 DoH 标签，防止拨号死锁。
	ServerTagDial = "dial-dns"
	// ServerTagDirect 是直连分流 DNS 服务器标签。
	ServerTagDirect = "direct-dns"
	// ServerTagRemote 是代理分流 DNS 服务器标签。
	ServerTagRemote = "remote-dns"
	// ServerTagHosts 是用户自定义静态 Hosts 服务器标签。
	ServerTagHosts = "hosts-dns"
)

var (
	// ErrInvalidStoreDir 表示 DNS 持久化根目录为空或非法。
	ErrInvalidStoreDir = errors.New("invalid dns store data directory")
	// ErrInvalidServer 表示 DNS 上游地址格式不合法或协议不受支持。
	ErrInvalidServer = errors.New("invalid dns server")
	// ErrInvalidStrategy 表示 DNS 解析策略不在允许枚举范围内。
	ErrInvalidStrategy = errors.New("invalid dns strategy")
	// ErrInvalidHostDomain 表示静态 Hosts 映射中的域名为空或包含非法字符。
	ErrInvalidHostDomain = errors.New("invalid host domain")
	// ErrInvalidHostIP 表示静态 Hosts 映射中的 IP 地址格式不合法。
	ErrInvalidHostIP = errors.New("invalid host ip")
)

// wellKnownDoHBootstrapIPs 为常见公共 DoH 提供直连 IP，使 DNS 客户端无需先解析 DoH 自身域名即可建连。
var wellKnownDoHBootstrapIPs = map[string]string{
	"doh.pub":            "1.12.12.12",
	"dns.alidns.com":     "223.5.5.5",
	"dns.google":         "8.8.8.8",
	"cloudflare-dns.com": "1.1.1.1",
}

// HostEntry 描述单条用户自定义的静态域名到 IP 映射。
type HostEntry struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
}

// Config 描述零配置分流 DNS 引擎的持久化设置，对应本地 dns.json。
type Config struct {
	DirectServer string      `json:"directServer"`
	RemoteServer string      `json:"remoteServer"`
	Strategy     string      `json:"strategy"`
	Hosts        []HostEntry `json:"hosts"`
}

type parsedServer struct {
	kind       string
	host       string
	port       uint16
	path       string
	serverName string
	isIP       bool
}

// DefaultConfig 返回开箱即用的分流 DNS 默认配置。
// 配合双栈 TUN 防泄漏时默认采用 ipv4_only，避免在纯 IPv4 Wi-Fi 或无 IPv6 出口的节点上产生黑洞。
func DefaultConfig() Config {
	return Config{
		DirectServer: DefaultDirectServer,
		RemoteServer: DefaultRemoteServer,
		Strategy:     StrategyIPv4Only,
		Hosts:        []HostEntry{},
	}
}

// Normalize 规整服务器地址、策略与 Hosts 项的空白与大小写，保持输出格式一致。
func (c Config) Normalize() Config {
	hosts := make([]HostEntry, 0, len(c.Hosts))
	for _, entry := range c.Hosts {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry.Domain)), ".")
		ip := strings.TrimSpace(entry.IP)
		hosts = append(hosts, HostEntry{
			Domain: domain,
			IP:     ip,
		})
	}
	return Config{
		DirectServer: strings.TrimSpace(c.DirectServer),
		RemoteServer: strings.TrimSpace(c.RemoteServer),
		Strategy:     strings.ToLower(strings.TrimSpace(c.Strategy)),
		Hosts:        hosts,
	}
}

// Validate 严格校验上下游 DNS 地址、解析策略及每条 Hosts IP，防止非法配置静默落盘。
func (c Config) Validate() error {
	if _, err := parseServerSpec(c.DirectServer); err != nil {
		return fmt.Errorf("directServer: %w", err)
	}
	if _, err := parseServerSpec(c.RemoteServer); err != nil {
		return fmt.Errorf("remoteServer: %w", err)
	}
	if !isValidStrategy(c.Strategy) {
		return fmt.Errorf("strategy %q: %w", c.Strategy, ErrInvalidStrategy)
	}
	for i, entry := range c.Hosts {
		if err := validateHostDomain(entry.Domain); err != nil {
			return fmt.Errorf("hosts[%d]: %w", i, err)
		}
		if _, err := netip.ParseAddr(entry.IP); err != nil {
			return fmt.Errorf("hosts[%d] ip %q: %w", i, entry.IP, ErrInvalidHostIP)
		}
	}
	return nil
}

func isValidStrategy(strategy string) bool {
	switch strategy {
	case StrategyPreferIPv4, StrategyIPv4Only, StrategyPreferIPv6:
		return true
	default:
		return false
	}
}

func validateHostDomain(domain string) error {
	if domain == "" || strings.ContainsAny(domain, " \t\r\n/:") {
		return fmt.Errorf("%q: %w", domain, ErrInvalidHostDomain)
	}
	return nil
}

func parseServerSpec(raw string) (parsedServer, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedServer{}, fmt.Errorf("empty server: %w", ErrInvalidServer)
	}

	if strings.Contains(trimmed, "://") {
		return parseURLServer(trimmed)
	}
	return parsePlainUDPServer(trimmed)
}

func parseURLServer(raw string) (parsedServer, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return parsedServer{}, fmt.Errorf("parse url %q: %w", raw, ErrInvalidServer)
	}

	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return parsedServer{}, fmt.Errorf("missing host in %q: %w", raw, ErrInvalidServer)
	}

	switch scheme {
	case "https":
		port, err := parseOptionalPort(u.Port(), 443)
		if err != nil {
			return parsedServer{}, err
		}
		path := u.Path
		if path == "" {
			path = "/dns-query"
		}
		_, ipErr := netip.ParseAddr(host)
		isIP := ipErr == nil
		serverName := ""
		if !isIP {
			serverName = strings.ToLower(host)
		}
		return parsedServer{
			kind:       "https",
			host:       strings.ToLower(host),
			port:       port,
			path:       path,
			serverName: serverName,
			isIP:       isIP,
		}, nil

	case "udp":
		if _, err := netip.ParseAddr(host); err != nil {
			return parsedServer{}, fmt.Errorf("udp dns requires ip host %q: %w", raw, ErrInvalidServer)
		}
		port, err := parseOptionalPort(u.Port(), 53)
		if err != nil {
			return parsedServer{}, err
		}
		return parsedServer{
			kind: "udp",
			host: host,
			port: port,
			isIP: true,
		}, nil

	default:
		return parsedServer{}, fmt.Errorf("unsupported scheme %q: %w", scheme, ErrInvalidServer)
	}
}

func parsePlainUDPServer(raw string) (parsedServer, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return parsedServer{
			kind: "udp",
			host: addr.String(),
			port: 53,
			isIP: true,
		}, nil
	}

	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return parsedServer{}, fmt.Errorf("invalid address %q: %w", raw, ErrInvalidServer)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return parsedServer{}, fmt.Errorf("plain dns requires ip %q: %w", raw, ErrInvalidServer)
	}
	port, err := parseOptionalPort(portStr, 53)
	if err != nil {
		return parsedServer{}, err
	}
	return parsedServer{
		kind: "udp",
		host: addr.String(),
		port: port,
		isIP: true,
	}, nil
}

func parseOptionalPort(raw string, defaultPort uint16) (uint16, error) {
	if raw == "" {
		return defaultPort, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil || val < 1 || val > 65535 {
		return 0, fmt.Errorf("invalid port %q: %w", raw, ErrInvalidServer)
	}
	return uint16(val), nil
}
