//go:build windows

package app

import (
	"os/exec"
	"syscall"
)

// hideWindow 隐藏 Windows GUI 进程拉起外部辅助命令时弹出的控制台窗口。
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
