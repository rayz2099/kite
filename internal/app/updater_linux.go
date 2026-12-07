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

// applyDownloadedUpdate 在 Linux 上安装新版本安装包：
// 已是 root 时直接运行包管理器，否则通过桌面 Polkit 同步提权安装；
// 仅在存在桌面图形会话时才启动脱离会话的重启脚本拉起新版 GUI，无头 SSH 场景不强行拉窗。
func applyDownloadedUpdate(ctx context.Context, installerPath, execPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	bin, args, err := linuxInstallerCommand(installerPath, os.Geteuid())
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("linux installer failed (%s): %w", msg, err)
		}
		return fmt.Errorf("linux installer failed: %w", err)
	}

	workDir := filepath.Dir(installerPath)
	if !hasLinuxDisplaySession() {
		// 无头 SSH 更新后无需拉起图形窗口，直接清理下载目录即可。
		_ = os.RemoveAll(workDir)
		return nil
	}

	relaunchBin := resolveLinuxRelaunchBinary(execPath)
	if relaunchBin == "" {
		return fmt.Errorf("resolve linux relaunch binary: empty path")
	}

	pidStr := strconv.Itoa(os.Getpid())
	relaunchCmd := exec.Command("/bin/sh", "-c", linuxRelaunchScript, "kite-updater", pidStr, relaunchBin, workDir)
	relaunchCmd.Dir = "/"
	relaunchCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := relaunchCmd.Start(); err != nil {
		return fmt.Errorf("launch linux relauncher: %w", err)
	}
	return nil
}

// linuxInstallerCommand 根据安装器后缀和当前有效 UID 构造执行命令；euid==0 时直跑包管理器以兼容 sudo 无头场景。
func linuxInstallerCommand(installerPath string, euid int) (string, []string, error) {
	lower := strings.ToLower(strings.TrimSpace(installerPath))
	var pkgCmd []string
	switch {
	case strings.HasSuffix(lower, ".rpm"):
		pkgCmd = []string{"rpm", "-Uvh", "--replacepkgs", installerPath}
	case strings.HasSuffix(lower, ".deb"):
		pkgCmd = []string{"dpkg", "-i", installerPath}
	default:
		return "", nil, fmt.Errorf("unsupported linux installer %q: %w", installerPath, ErrUnsupportedOS)
	}
	if euid == 0 {
		return pkgCmd[0], pkgCmd[1:], nil
	}
	// 非 root 场景禁用 pkexec 内置文本代理，强制走桌面 Polkit 弹窗，避免 GUI 无 /dev/tty 失败。
	return "pkexec", append([]string{"--disable-internal-agent"}, pkgCmd...), nil
}

// linuxInstallerArgs 保留给既有单测使用，返回经 pkexec 提权时的参数列表。
func linuxInstallerArgs(installerPath string) ([]string, error) {
	_, args, err := linuxInstallerCommand(installerPath, 1000)
	return args, err
}

func hasLinuxDisplaySession() bool {
	return strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
}

// resolveLinuxRelaunchBinary 优先使用标准系统安装入口 /usr/bin/kite，避免包升级替换路径后重启旧位置失效。
func resolveLinuxRelaunchBinary(execPath string) string {
	if info, err := os.Stat(defaultLinuxAppBinary); err == nil && !info.IsDir() {
		return defaultLinuxAppBinary
	}
	return strings.TrimSpace(execPath)
}
