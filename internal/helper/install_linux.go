//go:build linux

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rayz2099/kite/internal/ipc"
)

// IsInstalled 通过检查 systemd 服务单元文件是否存在，判断 Linux Helper 是否已安装。
func IsInstalled() bool {
	_, err := os.Stat(LinuxUnitPath)
	return err == nil
}

// Install 通过 Polkit（pkexec）单次提权将 Helper 安装至系统稳定路径、写入 systemd 单元并立即启用运行。
func Install(ctx context.Context, binaryPath string) error {
	if binaryPath == "" {
		return errors.New("install helper: empty binary path")
	}
	if !filepath.IsAbs(binaryPath) {
		return fmt.Errorf("install helper: binary path %q must be absolute", binaryPath)
	}
	info, err := os.Stat(binaryPath)
	if err != nil || info.IsDir() {
		return fmt.Errorf("install helper: source binary %q not accessible", binaryPath)
	}

	// systemd 单元始终指向系统稳定路径，避免引用易失的开发或解压目录。
	unitData, err := SystemdUnit(LinuxInstalledBinaryPath, ipc.DefaultEndpoint)
	if err != nil {
		return fmt.Errorf("install helper: %w", err)
	}

	// 写入临时单元文件前确保临时目录存在，避免进程继承失效 TMPDIR 时创建失败。
	if err := os.MkdirAll(os.TempDir(), 0o700); err != nil {
		return fmt.Errorf("ensure temp dir: %w", err)
	}
	tmpFile, err := os.CreateTemp("", "kite-helper-*.service")
	if err != nil {
		return fmt.Errorf("create temp unit: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if _, err := tmpFile.Write(unitData); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp unit: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp unit: %w", err)
	}

	shellCmd := buildLinuxInstallShellCommand(binaryPath, tmpPath)
	if err := runPkexecShell(ctx, shellCmd); err != nil {
		return fmt.Errorf("install helper: %w", err)
	}
	return nil
}

// Uninstall 通过 Polkit（pkexec）停用并移除 systemd Helper 单元、已安装二进制与残留 Socket 文件。
func Uninstall(ctx context.Context) error {
	shellCmd := buildLinuxUninstallShellCommand()
	if err := runPkexecShell(ctx, shellCmd); err != nil {
		return fmt.Errorf("uninstall helper: %w", err)
	}
	return nil
}

func runPkexecShell(ctx context.Context, shellCmd string) error {
	// 无头 SSH 等已具备 root 权限（如 sudo kite helper install）时直接执行，免去不存在的图形 Polkit 弹窗。
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, "sh", "-c", shellCmd)
		out, err := cmd.CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return fmt.Errorf("sh (%s): %w", msg, err)
			}
			return fmt.Errorf("sh: %w", err)
		}
		return nil
	}

	// GUI 进程没有控制终端 /dev/tty，禁用 pkexec 内置文本回退代理，
	// 仅走桌面会话的图形 Polkit Agent，避免无代理时返回晦涩的 /dev/tty 打开失败。
	cmd := exec.CommandContext(ctx, "pkexec", "--disable-internal-agent", "sh", "-c", shellCmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("pkexec (%s): %w", msg, err)
		}
		return fmt.Errorf("pkexec: %w", err)
	}
	return nil
}
