//go:build linux

package app

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
)

// applyDownloadedUpdate 在 Linux 上通过 pkexec 提权执行 dpkg 安装新版本 .deb 包。
func applyDownloadedUpdate(ctx context.Context, installerPath, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	cmd := exec.Command("pkexec", "dpkg", "-i", installerPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch linux installer: %w", err)
	}
	return nil
}
