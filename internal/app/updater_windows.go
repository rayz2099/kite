//go:build windows

package app

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
)

const (
	winDetachedProcess        = 0x00000008
	winCreateNewProcessGroup  = 0x00000200
)

// applyDownloadedUpdate 在 Windows 上以脱离进程组方式启动 NSIS 静默安装程序完成覆盖升级。
func applyDownloadedUpdate(ctx context.Context, installerPath, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	cmd := exec.Command(installerPath, "/S")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winDetachedProcess | winCreateNewProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch windows installer: %w", err)
	}
	return nil
}
