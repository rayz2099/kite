package helper

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"strings"
)

const (
	// LinuxServiceName 为 Linux systemd 系统级 Helper 服务单元名称。
	LinuxServiceName = "kite-helper.service"
	// LinuxUnitPath 为 Linux systemd Helper 服务单元的安装路径。
	LinuxUnitPath = "/etc/systemd/system/kite-helper.service"
	// LinuxInstalledBinaryDir 为 Linux 特权 Helper 的稳定安装目录。
	// 使用 /usr/local/bin 而非 /usr/local/libexec：Fedora/RHEL 在 SELinux Enforcing 下前者默认标签为 bin_t，
	// 后者为 usr_t，systemd（init_t）执行 usr_t 会被拒绝（203/EXEC）。
	LinuxInstalledBinaryDir = "/usr/local/bin"
	// LinuxInstalledBinaryPath 为 Linux 特权 Helper 的稳定安装二进制路径。
	LinuxInstalledBinaryPath = "/usr/local/bin/kite-helper"
	// LinuxWorkingDir 为 Linux Helper 服务的持久化工作目录，避免相对路径写入根目录。
	LinuxWorkingDir = "/var/lib/kite"
	// LinuxLogDir 为 Linux Helper 服务的系统日志目录，便于普通用户 GUI 只读排查。
	LinuxLogDir = "/var/log/kite"
	// LinuxDefaultSocket 为 Linux 平台 Helper 默认监听的 Unix Domain Socket 路径。
	LinuxDefaultSocket = "/var/run/kite-helper.sock"
)

// SystemdUnit 生成 Linux systemd 服务单元配置，用于注册随系统启动且失败自恢复的 root Helper。
func SystemdUnit(binaryPath, socketAddr string) ([]byte, error) {
	trimmedBin := strings.TrimSpace(binaryPath)
	if trimmedBin == "" {
		return nil, errors.New("systemd unit: empty binary path")
	}
	if !strings.HasPrefix(trimmedBin, "/") {
		return nil, fmt.Errorf("systemd unit: binary path %q must be absolute", binaryPath)
	}
	if strings.ContainsAny(trimmedBin, "\r\n") {
		return nil, fmt.Errorf("systemd unit: binary path %q contains newline", binaryPath)
	}

	resolvedSocket := cmp.Or(strings.TrimSpace(socketAddr), LinuxDefaultSocket)
	if strings.ContainsAny(resolvedSocket, "\r\n") {
		return nil, fmt.Errorf("systemd unit: socket path %q contains newline", socketAddr)
	}

	var buf bytes.Buffer
	buf.WriteString("[Unit]\n")
	buf.WriteString("Description=Kite Privileged Helper Service\n")
	buf.WriteString("After=network-online.target\n")
	buf.WriteString("Wants=network-online.target\n\n")
	buf.WriteString("[Service]\n")
	buf.WriteString("Type=simple\n")
	buf.WriteString("WorkingDirectory=" + LinuxWorkingDir + "\n")
	buf.WriteString("ExecStart=" + systemdQuoteArg(trimmedBin) + " --socket " + systemdQuoteArg(resolvedSocket) + "\n")
	buf.WriteString("Restart=on-failure\n")
	buf.WriteString("RestartSec=2s\n\n")
	buf.WriteString("[Install]\n")
	buf.WriteString("WantedBy=multi-user.target\n")

	return buf.Bytes(), nil
}

func buildLinuxInstallShellCommand(srcBinary, tmpUnit string) string {
	quotedBinDir := systemdShellQuote(LinuxInstalledBinaryDir)
	quotedWorkDir := systemdShellQuote(LinuxWorkingDir)
	quotedLogDir := systemdShellQuote(LinuxLogDir)
	quotedSrc := systemdShellQuote(srcBinary)
	quotedBin := systemdShellQuote(LinuxInstalledBinaryPath)
	quotedTmp := systemdShellQuote(tmpUnit)
	quotedUnit := systemdShellQuote(LinuxUnitPath)

	return strings.Join([]string{
		fmt.Sprintf("install -d -m 0755 -o root -g root %s %s %s", quotedBinDir, quotedWorkDir, quotedLogDir),
		fmt.Sprintf("(systemctl stop %s 2>/dev/null || true)", LinuxServiceName),
		fmt.Sprintf("install -m 0755 -o root -g root %s %s", quotedSrc, quotedBin),
		fmt.Sprintf("install -m 0644 -o root -g root %s %s", quotedTmp, quotedUnit),
		"systemctl daemon-reload",
		fmt.Sprintf("systemctl enable --now %s", LinuxServiceName),
	}, " && ")
}

func buildLinuxUninstallShellCommand() string {
	quotedUnit := systemdShellQuote(LinuxUnitPath)
	quotedBin := systemdShellQuote(LinuxInstalledBinaryPath)
	quotedSock := systemdShellQuote(LinuxDefaultSocket)

	return strings.Join([]string{
		fmt.Sprintf("(systemctl disable --now %s 2>/dev/null || true)", LinuxServiceName),
		fmt.Sprintf("rm -f %s %s %s", quotedUnit, quotedBin, quotedSock),
		"systemctl daemon-reload",
	}, " && ")
}

func systemdQuoteArg(arg string) string {
	if !strings.ContainsAny(arg, " \t\"\\") {
		return arg
	}
	escaped := strings.ReplaceAll(arg, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func systemdShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
