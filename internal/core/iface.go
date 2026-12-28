package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const (
	wireguardSocketPattern = "/var/run/wireguard/*.sock"
	autoWireGuard          = "auto:wireguard"
	autoTailscale          = "auto:tailscale"
	autoCIDRPrefix         = "auto:cidr:"
)

// NetInterface 描述系统网卡的最小快照，使动态接口解析可脱离真实内核网卡进行单元测试。
type NetInterface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Prefix
}

// InterfaceProbe 抽象 WireGuard 套接字与系统网卡探测，避免解析逻辑直接耦合宿主机网络环境。
type InterfaceProbe interface {
	WireGuardSockets() ([]string, error)
	NetInterfaces() ([]NetInterface, error)
}

// osInterfaceProbe 通过宿主机文件系统与 net 标准库实现实时接口探测。
type osInterfaceProbe struct{}

var _ InterfaceProbe = osInterfaceProbe{}

// WireGuardSockets 枚举当前活跃的 wireguard-go 控制套接字路径，用于识别真实 WireGuard utun 网卡。
func (osInterfaceProbe) WireGuardSockets() ([]string, error) {
	matches, err := filepath.Glob(wireguardSocketPattern)
	if err != nil {
		return nil, fmt.Errorf("glob wireguard sockets: %w", err)
	}
	slices.Sort(matches)
	return matches, nil
}

// NetInterfaces 采集宿主机网卡标志与 IP 前缀，用于过滤活跃网卡并匹配目标网段。
func (osInterfaceProbe) NetInterfaces() ([]NetInterface, error) {
	sysIfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}

	result := make([]NetInterface, 0, len(sysIfaces))
	for _, sysIface := range sysIfaces {
		rawAddrs, addrErr := sysIface.Addrs()
		if addrErr != nil {
			continue
		}
		prefixes := parseNetAddrs(rawAddrs)
		item := NetInterface{
			Name:  sysIface.Name,
			Flags: sysIface.Flags,
			Addrs: prefixes,
		}
		result = append(result, item)
	}
	return result, nil
}

// ResolveConfigInterfaces 将出站中的动态 bind_interface 改写为当前活跃网卡名；目标 VPN 未就绪时移除该键以防阻塞启动。
func ResolveConfigInterfaces(
	configJSON []byte,
	probe InterfaceProbe,
) (resolvedJSON []byte, bindings map[string]string, hasDynamic bool, err error) {
	if probe == nil {
		probe = osInterfaceProbe{}
	}

	var root map[string]json.RawMessage
	if err = json.Unmarshal(configJSON, &root); err != nil {
		return nil, nil, false, fmt.Errorf("parse config json: %w", err)
	}

	rawOutbounds, ok := root["outbounds"]
	if !ok || len(rawOutbounds) == 0 {
		return configJSON, nil, false, nil
	}

	var outbounds []json.RawMessage
	if err = json.Unmarshal(rawOutbounds, &outbounds); err != nil {
		return nil, nil, false, fmt.Errorf("parse outbounds: %w", err)
	}

	var (
		ifacesLoaded  bool
		socketsLoaded bool
		ifaces        []NetInterface
		ifaceMap      map[string]NetInterface
		sockets       []string
	)

	for i, rawOut := range outbounds {
		var outObj map[string]json.RawMessage
		if err = json.Unmarshal(rawOut, &outObj); err != nil {
			return nil, nil, false, fmt.Errorf("parse outbound[%d]: %w", i, err)
		}

		rawBind, hasBind := outObj["bind_interface"]
		if !hasBind {
			continue
		}

		var bindVal string
		if bindErr := json.Unmarshal(rawBind, &bindVal); bindErr != nil {
			continue
		}
		bindVal = strings.TrimSpace(bindVal)
		if !isDynamicBind(bindVal) {
			continue
		}

		hasDynamic = true
		if bindings == nil {
			bindings = make(map[string]string)
		}

		if !ifacesLoaded {
			ifaces, err = probe.NetInterfaces()
			if err != nil {
				return nil, nil, false, fmt.Errorf("probe network interfaces: %w", err)
			}
			ifaceMap = indexInterfaces(ifaces)
			ifacesLoaded = true
		}

		if needsWireGuardSockets(bindVal) && !socketsLoaded {
			sockets, err = probe.WireGuardSockets()
			if err != nil {
				return nil, nil, false, fmt.Errorf("probe wireguard sockets: %w", err)
			}
			socketsLoaded = true
		}

		target, resolveErr := resolveDynamicBind(bindVal, sockets, ifaces, ifaceMap)
		if resolveErr != nil {
			return nil, nil, false, resolveErr
		}

		key := outboundBindingKey(outObj, i)
		bindings[key] = target

		if target == "" {
			delete(outObj, "bind_interface")
		} else {
			encoded, encErr := json.Marshal(target)
			if encErr != nil {
				return nil, nil, false, fmt.Errorf("encode bind_interface %q: %w", target, encErr)
			}
			outObj["bind_interface"] = encoded
		}

		updatedOut, marshalErr := json.Marshal(outObj)
		if marshalErr != nil {
			return nil, nil, false, fmt.Errorf("marshal outbound[%d]: %w", i, marshalErr)
		}
		outbounds[i] = updatedOut
	}

	if !hasDynamic {
		return configJSON, nil, false, nil
	}

	updatedOutbounds, err := json.Marshal(outbounds)
	if err != nil {
		return nil, nil, false, fmt.Errorf("marshal outbounds: %w", err)
	}
	root["outbounds"] = updatedOutbounds

	resolvedJSON, err = json.Marshal(root)
	if err != nil {
		return nil, nil, false, fmt.Errorf("marshal resolved config: %w", err)
	}
	return resolvedJSON, bindings, true, nil
}

func resolveDynamicBind(
	bindVal string,
	sockets []string,
	ifaces []NetInterface,
	ifaceMap map[string]NetInterface,
) (string, error) {
	switch {
	case bindVal == autoWireGuard:
		return resolveWireGuard("", sockets, ifaceMap), nil
	case isLegacyUtun(bindVal):
		return resolveWireGuard(bindVal, sockets, ifaceMap), nil
	case bindVal == autoTailscale:
		return resolveTailscale(ifaces), nil
	case strings.HasPrefix(bindVal, autoCIDRPrefix):
		rawCIDR := strings.TrimPrefix(bindVal, autoCIDRPrefix)
		prefix, err := netip.ParsePrefix(rawCIDR)
		if err != nil {
			return "", fmt.Errorf("parse bind_interface cidr %q: %w", bindVal, err)
		}
		return resolveCIDR(prefix, ifaces), nil
	default:
		return "", nil
	}
}

func resolveWireGuard(preferred string, sockets []string, ifaceMap map[string]NetInterface) string {
	candidates := make([]string, 0, len(sockets))
	for _, entry := range sockets {
		name := parseSocketName(entry)
		if name == "" {
			continue
		}
		iface, ok := ifaceMap[name]
		if !ok || !isInterfaceActive(iface) {
			continue
		}
		if hasTailscaleAddr(iface) || hasKiteTUNAddr(iface) {
			continue
		}
		candidates = append(candidates, name)
	}
	if len(candidates) == 0 {
		return ""
	}
	slices.Sort(candidates)
	candidates = slices.Compact(candidates)
	if preferred != "" && slices.Contains(candidates, preferred) {
		return preferred
	}
	return candidates[0]
}

func resolveTailscale(ifaces []NetInterface) string {
	candidates := make([]string, 0)
	for _, iface := range ifaces {
		if !isInterfaceActive(iface) {
			continue
		}
		if hasKiteTUNAddr(iface) {
			continue
		}
		if hasTailscaleAddr(iface) {
			candidates = append(candidates, iface.Name)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	slices.Sort(candidates)
	return candidates[0]
}

func resolveCIDR(target netip.Prefix, ifaces []NetInterface) string {
	candidates := make([]string, 0)
	for _, iface := range ifaces {
		if !isInterfaceActive(iface) {
			continue
		}
		if hasCIDRAddr(iface, target) {
			candidates = append(candidates, iface.Name)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	slices.Sort(candidates)
	return candidates[0]
}

func isDynamicBind(val string) bool {
	if val == autoWireGuard || val == autoTailscale {
		return true
	}
	if strings.HasPrefix(val, autoCIDRPrefix) {
		return true
	}
	return isLegacyUtun(val)
}

func needsWireGuardSockets(val string) bool {
	return val == autoWireGuard || isLegacyUtun(val)
}

func isLegacyUtun(val string) bool {
	if !strings.HasPrefix(val, "utun") {
		return false
	}
	suffix := strings.TrimPrefix(val, "utun")
	if suffix == "" {
		return false
	}
	for i := range len(suffix) {
		ch := suffix[i]
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func isInterfaceActive(iface NetInterface) bool {
	want := net.FlagUp | net.FlagRunning
	return iface.Flags&want == want
}

func hasTailscaleAddr(iface NetInterface) bool {
	tsV4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
	tsV6 := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}), 48)
	for _, p := range iface.Addrs {
		ip := p.Addr().Unmap()
		if tsV4.Contains(ip) || tsV6.Contains(ip) {
			return true
		}
	}
	return false
}

func hasKiteTUNAddr(iface NetInterface) bool {
	kiteTUN := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 0, 0}), 15)
	for _, p := range iface.Addrs {
		ip := p.Addr().Unmap()
		if kiteTUN.Contains(ip) {
			return true
		}
	}
	return false
}

func hasCIDRAddr(iface NetInterface, target netip.Prefix) bool {
	for _, p := range iface.Addrs {
		ip := p.Addr().Unmap()
		if target.Contains(ip) {
			return true
		}
	}
	return false
}

// hasHostGlobalIPv6 判断宿主机物理/非 Kite TUN 网卡是否存在公网全局单播 IPv6 地址。
// 排除 ULA（fc00::/7，含 Tailscale fd7a:... 与 Kite TUN fdfe:...）与链路本地（fe80::/10），
// 避免纯 IPv4 网络下误将虚拟网卡地址当作公网 IPv6 出口。
func hasHostGlobalIPv6(ifaces []NetInterface) bool {
	for _, iface := range ifaces {
		if !isInterfaceActive(iface) || iface.Flags&net.FlagLoopback != 0 || hasKiteTUNAddr(iface) {
			continue
		}
		for _, p := range iface.Addrs {
			ip := p.Addr().Unmap()
			if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// probeHostGlobalIPv6 探测宿主机当前是否具备公网 IPv6 出口；Linux 若全局禁用 IPv6 直接返回 false。
func probeHostGlobalIPv6(probe InterfaceProbe) (bool, error) {
	if probe == nil {
		probe = osInterfaceProbe{}
	}
	if runtime.GOOS == "linux" && isLinuxIPv6Disabled(os.ReadFile) {
		return false, nil
	}
	ifaces, err := probe.NetInterfaces()
	if err != nil {
		return false, fmt.Errorf("probe host ipv6: %w", err)
	}
	return hasHostGlobalIPv6(ifaces), nil
}

func parseSocketName(entry string) string {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return ""
	}
	base := filepath.Base(trimmed)
	return strings.TrimSuffix(base, ".sock")
}

func indexInterfaces(ifaces []NetInterface) map[string]NetInterface {
	m := make(map[string]NetInterface, len(ifaces))
	for _, iface := range ifaces {
		m[iface.Name] = iface
	}
	return m
}

func outboundBindingKey(outObj map[string]json.RawMessage, idx int) string {
	rawTag, ok := outObj["tag"]
	if ok {
		var tag string
		if err := json.Unmarshal(rawTag, &tag); err == nil && tag != "" {
			return tag
		}
	}
	return fmt.Sprintf("outbound[%d]", idx)
}

func parseNetAddrs(rawAddrs []net.Addr) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(rawAddrs))
	for _, a := range rawAddrs {
		switch v := a.(type) {
		case *net.IPNet:
			ip, ok := netip.AddrFromSlice(v.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, _ := v.Mask.Size()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones))
		case *net.IPAddr:
			ip, ok := netip.AddrFromSlice(v.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return prefixes
}
