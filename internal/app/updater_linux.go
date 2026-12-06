//go:build linux

package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const defaultLinuxAppBinary = "/usr/bin/kite"

const linuxRelaunchScript = `
set -eu
PID="$1"
BIN="$2"
WORK_DIR="$3"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 40 ]; do
  sleep 0.2
  i=$((i + 1))
done

rm -rf "$WORK_DIR"
trap - EXIT
cd /
if [ -n "${TMPDIR:-}" ] && [ ! -d "$TMPDIR" ]; then
  unset TMPDIR
fi
nohup "$BIN" >/dev/null 2>&1 </dev/null &
`

// applyDownloadedUpdate 在 Linux 上通过桌面 Polkit 同步提权安装新版本安装包，
// 确认安装成功后再启动脱离会话的重启脚本等待旧进程退出并拉起新版本 Kite。
func applyDownloadedUpdate(ctx context.Context, installerPath, execPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	args, err := linuxInstallerArgs(installerPath)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, "pkexec", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("linux installer failed (%s): %w", msg, err)
		}
		return fmt.Errorf("linux installer failed: %w", err)
	}

	relaunchBin := resolveLinuxRelaunchBinary(execPath)
	if relaunchBin == "" {
		return fmt.Errorf("resolve linux relaunch binary: empty path")
	}

	workDir := filepath.Dir(installerPath)
	pidStr := strconv.Itoa(os.Getpid())
	relaunchCmd := exec.Command("/bin/sh", "-c", linuxRelaunchScript, "kite-updater", pidStr, relaunchBin, workDir)
	relaunchCmd.Dir = "/"
	relaunchCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := relaunchCmd.Start(); err != nil {
		return fmt.Errorf("launch linux relauncher: %w", err)
	}
	return nil
}

// linuxInstallerArgs 根据安装包后缀构造 pkexec 下游安装命令参数。
// 禁用 pkexec 内置文本回退代理，强制走桌面会话的图形 Polkit Agent，避免 GUI 进程缺少 /dev/tty 报错退出。
func linuxInstallerArgs(installerPath string) ([]string, error) {
	lower := strings.ToLower(strings.TrimSpace(installerPath))
	switch {
	case strings.HasSuffix(lower, ".rpm"):
		return []string{"--disable-internal-agent", "rpm", "-Uvh", "--replacepkgs", installerPath}, nil
	case strings.HasSuffix(lower, ".deb"):
		return []string{"--disable-internal-agent", "dpkg", "-i", installerPath}, nil
	default:
		return nil, fmt.Errorf("unsupported linux installer %q: %w", installerPath, ErrUnsupportedOS)
	}
}

// resolveLinuxRelaunchBinary 优先使用标准系统安装入口 /usr/bin/kite，避免包升级替换路径后重启旧位置失效。
func resolveLinuxRelaunchBinary(execPath string) string {
	if info, err := os.Stat(defaultLinuxAppBinary); err == nil && !info.IsDir() {
		return defaultLinuxAppBinary
	}
	return strings.TrimSpace(execPath)
}
