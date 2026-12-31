package router

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultListenAddr 仅监听路由器内网地址，避免无意将控制面暴露到 WAN。
	DefaultListenAddr = "0.0.0.0:9099"
	// DefaultDataDir 为 OpenWrt 持久化配置与 cache.db 目录（位于 /overlay）。
	DefaultDataDir = "/etc/kite"
	// DefaultTProxyPort 为 TPROXY 监听端口（仅绑定回环地址）。
	DefaultTProxyPort = 7893
	// DefaultDNSPort 为 sing-box 接管 dnsmasq 上游的本机 DNS 端口。
	DefaultDNSPort = 1053
	// DefaultMixedPort 为局域网 HTTP/SOCKS5 混合代理端口。
	DefaultMixedPort = 1088
	// DefaultLanIface 为 OpenWrt 默认局域网桥接接口。
	DefaultLanIface = "br-lan"
	// DefaultMode 为默认出站分流模式。
	DefaultMode = "rule"
	// ProxyModeTProxy 表示使用 mangle 表 TPROXY 接管 TCP/UDP（需内核支持 xt_TPROXY）。
	ProxyModeTProxy = "tproxy"
	// ProxyModeRedirect 表示使用 nat 表 REDIRECT 接管 TCP（兼容无 xt_TPROXY 的旧内核）。
	ProxyModeRedirect = "redirect"
	// DefaultProxyMode 保持既有 GL-MT3600BE 的默认透明代理模式不变。
	DefaultProxyMode = ProxyModeTProxy
	// DefaultSubUpdateIntervalHours 为订阅自动更新默认周期。
	DefaultSubUpdateIntervalHours = 6
	// DefaultFWMark 为 sing-box 自身出站标记，配合 iptables 首条放行防止回环死锁。
	DefaultFWMark = 255
)

var (
	// ErrInvalidConfig 表示路由器配置文件字段非法。
	ErrInvalidConfig = errors.New("invalid router config")
	// ErrUnauthorized 表示管理 API 请求缺少或携带了错误的 Token。
	ErrUnauthorized = errors.New("unauthorized")
)

// Config 描述 Kite Router 守护进程的持久化运行参数。
type Config struct {
	ListenAddr             string   `json:"listenAddr"`
	APIToken               string   `json:"apiToken"`
	DataDir                string   `json:"dataDir"`
	SubURL                 string   `json:"subUrl"`
	SubUpdateIntervalHours int      `json:"subUpdateIntervalHours"`
	TProxyPort             int      `json:"tproxyPort"`
	DNSPort                int      `json:"dnsPort"`
	MixedPort              int      `json:"mixedPort"`
	LanIface               string   `json:"lanIface"`
	BridgeInIface          string   `json:"bridgeInIface,omitempty"`
	Mode                   string   `json:"mode"`
	ProxyMode              string   `json:"proxyMode"`
	TProxyEnabled          bool     `json:"tproxyEnabled"`
	TProxyAllUDP           bool     `json:"tproxyAllUdp,omitempty"`
	DNSRedirectEnabled     bool     `json:"dnsRedirectEnabled"`
	HijackDNS              bool     `json:"hijackDns,omitempty"`
	FakeIPEnabled          *bool    `json:"fakeIpEnabled,omitempty"`
	DirectDomainSuffixes   []string `json:"directDomainSuffixes,omitempty"`
	LogLevel               string   `json:"logLevel"`
}

// UseFakeIP 判断当前配置是否启用 FakeIP；未显式指定时 tproxy 默认开启、redirect 默认关闭，
// 因为 REDIRECT 仅接管 TCP，若强发 FakeIP 会导致 ping/UDP 与内网域名访问异常。
func (c Config) UseFakeIP() bool {
	if c.FakeIPEnabled != nil {
		return *c.FakeIPEnabled
	}
	return c.ProxyMode != ProxyModeRedirect
}

// DefaultConfig 返回适配 OpenWrt（含 GL-MT3600BE）的安全默认配置。
func DefaultConfig() Config {
	return Config{
		ListenAddr:             DefaultListenAddr,
		DataDir:                DefaultDataDir,
		SubUpdateIntervalHours: DefaultSubUpdateIntervalHours,
		TProxyPort:             DefaultTProxyPort,
		DNSPort:                DefaultDNSPort,
		MixedPort:              DefaultMixedPort,
		LanIface:               DefaultLanIface,
		Mode:                   DefaultMode,
		ProxyMode:              DefaultProxyMode,
		TProxyEnabled:          true,
		DNSRedirectEnabled:     true,
		LogLevel:               "info",
	}
}

// LoadConfig 从磁盘读取并规整路由器配置。
func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read router config %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse router config %s: %w", path, err)
	}
	cfg = cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// SaveConfig 原子写入路由器配置，防止进程异常退出时写坏配置文件。
func SaveConfig(path string, cfg Config) error {
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal router config: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write temp router config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace router config %s: %w", path, err)
	}
	return nil
}

// Normalize 填充缺失的默认值并规整空白与大小写。
func (c Config) Normalize() Config {
	c.ListenAddr = cmp.Or(strings.TrimSpace(c.ListenAddr), DefaultListenAddr)
	c.APIToken = strings.TrimSpace(c.APIToken)
	c.DataDir = cmp.Or(strings.TrimSpace(c.DataDir), DefaultDataDir)
	c.SubURL = strings.TrimSpace(c.SubURL)
	if c.SubUpdateIntervalHours <= 0 {
		c.SubUpdateIntervalHours = DefaultSubUpdateIntervalHours
	}
	if c.TProxyPort <= 0 {
		c.TProxyPort = DefaultTProxyPort
	}
	if c.DNSPort <= 0 {
		c.DNSPort = DefaultDNSPort
	}
	if c.MixedPort <= 0 {
		c.MixedPort = DefaultMixedPort
	}
	c.LanIface = cmp.Or(strings.TrimSpace(c.LanIface), DefaultLanIface)
	c.BridgeInIface = strings.TrimSpace(c.BridgeInIface)
	c.Mode = cmp.Or(strings.ToLower(strings.TrimSpace(c.Mode)), DefaultMode)
	c.ProxyMode = cmp.Or(strings.ToLower(strings.TrimSpace(c.ProxyMode)), DefaultProxyMode)
	c.DirectDomainSuffixes = normalizeDomainSuffixes(c.DirectDomainSuffixes)
	c.LogLevel = cmp.Or(strings.ToLower(strings.TrimSpace(c.LogLevel)), "info")
	return c
}

func normalizeDomainSuffixes(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		suffix := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(item)), ".")
		if suffix == "" {
			continue
		}
		if _, dup := seen[suffix]; dup {
			continue
		}
		seen[suffix] = struct{}{}
		out = append(out, suffix)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Validate 校验端口、订阅地址与模式枚举，避免错误参数污染防火墙或 Core。
func (c Config) Validate() error {
	if c.SubURL == "" {
		return fmt.Errorf("subUrl is required: %w", ErrInvalidConfig)
	}
	if !validPort(c.TProxyPort) || !validPort(c.DNSPort) || !validPort(c.MixedPort) {
		return fmt.Errorf("invalid port range: %w", ErrInvalidConfig)
	}
	switch c.Mode {
	case "rule", "global", "direct":
	default:
		return fmt.Errorf("invalid mode %q: %w", c.Mode, ErrInvalidConfig)
	}
	switch c.ProxyMode {
	case ProxyModeTProxy, ProxyModeRedirect:
	default:
		return fmt.Errorf("invalid proxyMode %q: %w", c.ProxyMode, ErrInvalidConfig)
	}
	return nil
}

func validPort(p int) bool {
	return p > 0 && p <= 65535
}
