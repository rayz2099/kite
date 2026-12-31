//go:build linux

package router

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	tproxyChainName   = "KITE_TPROXY"
	redirectChainName = "KITE_REDIRECT"
	tproxyTableID     = "100"
	tproxyFWMark      = "0x1"
	dnsmasqConfPath   = "/tmp/dnsmasq.d/99-kite.conf"
	cnIPSetName       = "kite_cn"
	cnIPSetFileName   = "cn-ipv4.txt"
	kernelUDPMaxBuf   = "4194304"
)

var bypassCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",
}

// ApplyTProxy 仅在 mangle PREROUTING -i <lanIface> 挂载透明代理链，绝不碰 OUTPUT，保证路由器自身 SSH 与 WAN 永不断连。
// 默认仅接管 TCP 与 FakeIP 段 UDP（tproxyAllUDP=false），放行裸 IP UDP 以保障 Tailscale STUN/WireGuard/Peer-Relay、WebRTC 与 NTP 正常工作。
func ApplyTProxy(ctx context.Context, lanIface string, tproxyPort int, tproxyAllUDP bool) error {
	iface := strings.TrimSpace(lanIface)
	if iface == "" {
		return fmt.Errorf("apply tproxy: empty lan interface: %w", ErrInvalidConfig)
	}
	if !validPort(tproxyPort) {
		return fmt.Errorf("apply tproxy: invalid port %d: %w", tproxyPort, ErrInvalidConfig)
	}

	// 先清理残留规则，确保幂等重入。
	_ = CleanupTProxy(ctx)

	portStr := strconv.Itoa(tproxyPort)
	fwMarkHex := fmt.Sprintf("0x%x", DefaultFWMark)

	setupCmds := [][]string{
		{"ip", "rule", "add", "fwmark", tproxyFWMark, "lookup", tproxyTableID, "pref", "100"},
		{"ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tproxyTableID},
		{"iptables", "-t", "mangle", "-N", tproxyChainName},
		// 首条放行 sing-box 自身出站标记，防止代理流量再次落入 TPROXY 形成死循环。
		{"iptables", "-t", "mangle", "-A", tproxyChainName, "-m", "mark", "--mark", fwMarkHex, "-j", "RETURN"},
		// LAN 发往 53 的 DNS 交给 dnsmasq（再转发给 kite dns-in），不进入 TPROXY。
		{"iptables", "-t", "mangle", "-A", tproxyChainName, "-p", "udp", "--dport", "53", "-j", "RETURN"},
		{"iptables", "-t", "mangle", "-A", tproxyChainName, "-p", "tcp", "--dport", "53", "-j", "RETURN"},
		// FakeIP 网段必须优先于保留/私网规则劫持。
		{"iptables", "-t", "mangle", "-A", tproxyChainName, "-d", fakeIPv4Range, "-p", "tcp", "-j", "TPROXY", "--on-port", portStr, "--on-ip", "127.0.0.1", "--tproxy-mark", tproxyFWMark + "/" + tproxyFWMark},
		{"iptables", "-t", "mangle", "-A", tproxyChainName, "-d", fakeIPv4Range, "-p", "udp", "-j", "TPROXY", "--on-port", portStr, "--on-ip", "127.0.0.1", "--tproxy-mark", tproxyFWMark + "/" + tproxyFWMark},
	}

	for _, cidr := range bypassCIDRs {
		setupCmds = append(setupCmds, []string{"iptables", "-t", "mangle", "-A", tproxyChainName, "-d", cidr, "-j", "RETURN"})
	}

	// 若系统预置了 kite_cn ipset，则国内 IP 直接放行以保留 mtkhnat 硬件 NAT 卸载能力。
	if hasIPSet(ctx, "kite_cn") {
		setupCmds = append(setupCmds, []string{"iptables", "-t", "mangle", "-A", tproxyChainName, "-m", "set", "--match-set", "kite_cn", "dst", "-j", "RETURN"})
	}

	setupCmds = append(setupCmds,
		[]string{"iptables", "-t", "mangle", "-A", tproxyChainName, "-p", "tcp", "-j", "TPROXY", "--on-port", portStr, "--on-ip", "127.0.0.1", "--tproxy-mark", tproxyFWMark + "/" + tproxyFWMark},
	)
	// 仅在显式开启 tproxyAllUdp 时劫持裸 IP UDP，避免劫持无域名/SNI 的 Tailscale STUN 与随机端口 WireGuard/Peer-Relay。
	if tproxyAllUDP {
		setupCmds = append(setupCmds,
			[]string{"iptables", "-t", "mangle", "-A", tproxyChainName, "-p", "udp", "-j", "TPROXY", "--on-port", portStr, "--on-ip", "127.0.0.1", "--tproxy-mark", tproxyFWMark + "/" + tproxyFWMark},
		)
	}
	setupCmds = append(setupCmds,
		[]string{"iptables", "-t", "mangle", "-I", "PREROUTING", "1", "-i", iface, "-j", tproxyChainName},
	)

	for _, args := range setupCmds {
		if err := runCmd(ctx, args[0], args[1:]...); err != nil {
			_ = CleanupTProxy(ctx)
			return fmt.Errorf("apply tproxy (%s): %w", strings.Join(args, " "), err)
		}
	}
	// 切换或重装 TPROXY 后清理旧 UDP conntrack，避免残留未经 SNAT 的流表项因持续保活而卡死在 180s 超时环路中。
	flushUDPConntrack(ctx)
	return nil
}

// CleanupTProxy 移除所有 Kite TPROXY iptables 规则与策略路由，失败不阻塞主流程。
func CleanupTProxy(ctx context.Context) error {
	cleanupChain(ctx, "mangle", tproxyChainName)
	for range 4 {
		if exec.CommandContext(ctx, "ip", "rule", "del", "fwmark", tproxyFWMark, "lookup", tproxyTableID).Run() != nil {
			break
		}
	}
	_ = exec.CommandContext(ctx, "ip", "route", "flush", "table", tproxyTableID).Run()
	// 移除规则后同步释放旧 UDP conntrack，确保后续直连流量重新走 POSTROUTING MASQUERADE。
	flushUDPConntrack(ctx)
	return nil
}

// flushUDPConntrack 在存在 conntrack 工具时尽最大努力清理 UDP 流表，避免 TPROXY 切换后残留毒化表项；
// 若设备未安装 conntrack（如精简原厂固件）则静默跳过，不阻塞主流程。
func flushUDPConntrack(ctx context.Context) {
	if _, err := exec.LookPath("conntrack"); err != nil {
		return
	}
	_ = exec.CommandContext(ctx, "conntrack", "-D", "-p", "udp").Run()
}

// ApplyRedirect 仅在 nat PREROUTING 挂载 TCP REDIRECT 链，适配缺少 xt_TPROXY 的旧内核（如 Linux 4.4）；
// 当指定 bridgeInIface（如 wl+）时，通过 xt_physdev 仅接管进入指定桥接端口的 AP 客户端流量。
func ApplyRedirect(ctx context.Context, lanIface, bridgeInIface string, redirectPort, dnsPort int, hijackDNS bool) error {
	iface := strings.TrimSpace(lanIface)
	if iface == "" {
		return fmt.Errorf("apply redirect: empty lan interface: %w", ErrInvalidConfig)
	}
	if !validPort(redirectPort) {
		return fmt.Errorf("apply redirect: invalid redirect port %d: %w", redirectPort, ErrInvalidConfig)
	}
	if hijackDNS && !validPort(dnsPort) {
		return fmt.Errorf("apply redirect: invalid dns port %d: %w", dnsPort, ErrInvalidConfig)
	}

	// 先清理残留规则，确保幂等重入。
	_ = CleanupRedirect(ctx)

	portStr := strconv.Itoa(redirectPort)
	fwMarkHex := fmt.Sprintf("0x%x", DefaultFWMark)
	bridgePort := strings.TrimSpace(bridgeInIface)

	setupCmds := [][]string{
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
	}
	if bridgePort != "" {
		// 确保桥接帧经过 iptables nat PREROUTING，才能在不改客户端网关的情况下完成 AP 透明代理。
		setupCmds = append(setupCmds, []string{"sysctl", "-w", "net.bridge.bridge-nf-call-iptables=1"})
		_ = runCmd(ctx, "sysctl", "-w", "net.ipv4.conf."+iface+".send_redirects=0")
	}

	setupCmds = append(setupCmds,
		[]string{"iptables", "-t", "nat", "-N", redirectChainName},
		// 首条放行 sing-box 自身出站标记，防止代理流量回环。
		[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-m", "mark", "--mark", fwMarkHex, "-j", "RETURN"},
	)

	if hijackDNS {
		dnsPortStr := strconv.Itoa(dnsPort)
		// 客户端未修改 DNS 时直接透明劫持任意 53 端口查询至 kite dns-in。
		setupCmds = append(setupCmds,
			[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPortStr},
			[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPortStr},
		)
	} else {
		// LAN 发往 53 的 TCP DNS 交给 dnsmasq（再转发给 kite dns-in）。
		setupCmds = append(setupCmds,
			[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-p", "tcp", "--dport", "53", "-j", "RETURN"},
		)
	}

	// FakeIP 网段必须优先于保留/私网规则劫持。
	setupCmds = append(setupCmds,
		[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-d", fakeIPv4Range, "-p", "tcp", "-j", "REDIRECT", "--to-ports", portStr},
	)

	for _, cidr := range bypassCIDRs {
		setupCmds = append(setupCmds, []string{"iptables", "-t", "nat", "-A", redirectChainName, "-d", cidr, "-j", "RETURN"})
	}

	// 若系统预置了 kite_cn ipset，则国内 IP 直接放行以保留内核硬件/NSS 卸载。
	if hasIPSet(ctx, cnIPSetName) {
		setupCmds = append(setupCmds, []string{"iptables", "-t", "nat", "-A", redirectChainName, "-m", "set", "--match-set", cnIPSetName, "dst", "-j", "RETURN"})
	}

	setupCmds = append(setupCmds,
		[]string{"iptables", "-t", "nat", "-A", redirectChainName, "-p", "tcp", "-j", "REDIRECT", "--to-ports", portStr},
	)
	if bridgePort != "" {
		setupCmds = append(setupCmds,
			[]string{"iptables", "-t", "nat", "-I", "PREROUTING", "1", "-i", iface, "-m", "physdev", "--physdev-in", bridgePort, "-j", redirectChainName},
		)
	} else {
		setupCmds = append(setupCmds,
			[]string{"iptables", "-t", "nat", "-I", "PREROUTING", "1", "-i", iface, "-j", redirectChainName},
		)
	}

	for _, args := range setupCmds {
		if err := runCmd(ctx, args[0], args[1:]...); err != nil {
			_ = CleanupRedirect(ctx)
			return fmt.Errorf("apply redirect (%s): %w", strings.Join(args, " "), err)
		}
	}
	return nil
}

// CleanupRedirect 移除所有 Kite REDIRECT iptables 规则，失败不阻塞主流程。
func CleanupRedirect(ctx context.Context) error {
	cleanupChain(ctx, "nat", redirectChainName)
	return nil
}

func cleanupChain(ctx context.Context, table, chain string) {
	// 反复移除 PREROUTING 对自定义链的引用（兼容历史重复挂载）。
	for range 8 {
		out, err := exec.CommandContext(ctx, "iptables", "-t", table, "-S", "PREROUTING").Output()
		if err != nil {
			break
		}
		removed := false
		for line := range strings.SplitSeq(string(out), "\n") {
			if !strings.Contains(line, chain) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != "-A" {
				continue
			}
			delArgs := append([]string{"-t", table, "-D"}, fields[1:]...)
			if exec.CommandContext(ctx, "iptables", delArgs...).Run() == nil {
				removed = true
			}
		}
		if !removed {
			break
		}
	}
	_ = exec.CommandContext(ctx, "iptables", "-t", table, "-F", chain).Run()
	_ = exec.CommandContext(ctx, "iptables", "-t", table, "-X", chain).Run()
}

// ApplyDNSRedirect 通过 dnsmasq drop-in 配置将默认上游指向本机 kite dns-in，不改动原厂主配置文件。
func ApplyDNSRedirect(ctx context.Context, dnsPort int) error {
	if !validPort(dnsPort) {
		return fmt.Errorf("apply dns redirect: invalid port %d: %w", dnsPort, ErrInvalidConfig)
	}
	if err := os.MkdirAll("/tmp/dnsmasq.d", 0o755); err != nil {
		return fmt.Errorf("create dnsmasq.d: %w", err)
	}
	// 仅覆写上游为本机 kite dns-in（不可重复声明主配置已有的 cache-size，避免 dnsmasq 启动报 illegal repeated keyword）。
	content := fmt.Sprintf("no-resolv\nserver=127.0.0.1#%d\n", dnsPort)
	if err := os.WriteFile(dnsmasqConfPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", dnsmasqConfPath, err)
	}
	if err := reloadDNSMasq(ctx); err != nil {
		_ = os.Remove(dnsmasqConfPath)
		_ = reloadDNSMasq(ctx)
		return err
	}
	return nil
}

// CleanupDNSRedirect 删除 drop-in 配置并通知 dnsmasq 恢复原厂上游 DNS。
func CleanupDNSRedirect(ctx context.Context) error {
	err := os.Remove(dnsmasqConfPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", dnsmasqConfPath, err)
	}
	return reloadDNSMasq(ctx)
}

func reloadDNSMasq(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "/etc/init.d/dnsmasq", "restart").Run(); err != nil {
		return fmt.Errorf("restart dnsmasq: %w", err)
	}
	return nil
}

// TuneKernelBuffers 调大内核 socket 缓冲上限至 4MB，解除 Hysteria2/QUIC 高 BDP 吞吐瓶颈。
func TuneKernelBuffers(ctx context.Context) error {
	for _, key := range []string{"net.core.rmem_max", "net.core.wmem_max"} {
		if err := runCmd(ctx, "sysctl", "-w", key+"="+kernelUDPMaxBuf); err != nil {
			return fmt.Errorf("tune %s: %w", key, err)
		}
	}
	return nil
}

// LoadCNIPSet 使用 ipset restore 批量原子导入国内 IPv4 CIDR，使国内直连直接在内核层放行走 mtkhnat 硬件卸载。
func LoadCNIPSet(ctx context.Context, dataDir string) (int, error) {
	if _, err := exec.LookPath("ipset"); err != nil {
		return 0, fmt.Errorf("ipset unavailable: %w", err)
	}
	filePath := filepath.Join(dataDir, cnIPSetFileName)
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return 0, err
	}
	var b strings.Builder
	b.WriteString("create " + cnIPSetName + " hash:net family inet hashsize 2048 maxelem 65536 -exist\n")
	b.WriteString("flush " + cnIPSetName + "\n")
	count := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		cidr := strings.TrimSpace(line)
		if cidr == "" || strings.HasPrefix(cidr, "#") {
			continue
		}
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		b.WriteString("add ")
		b.WriteString(cnIPSetName)
		b.WriteByte(' ')
		b.WriteString(p.String())
		b.WriteByte('\n')
		count++
	}
	if count == 0 {
		return 0, fmt.Errorf("no valid ipv4 cidrs in %s", filePath)
	}
	cmd := exec.CommandContext(ctx, "ipset", "restore", "-!")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return 0, fmt.Errorf("ipset restore: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return count, nil
}

func hasIPSet(ctx context.Context, name string) bool {
	if _, err := exec.LookPath("ipset"); err != nil {
		return false
	}
	return exec.CommandContext(ctx, "ipset", "list", "-n", name).Run() == nil
}

func runCmd(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}
