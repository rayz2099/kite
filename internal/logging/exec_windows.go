//go:build windows

package logging

import (
	"os/exec"
	"syscall"
)

// hideWindow 隐藏 Windows GUI 进程拉起子进程时可能弹出的控制台黑窗。
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
