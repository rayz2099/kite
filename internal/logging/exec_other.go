//go:build !windows

package logging

import "os/exec"

// hideWindow 在非 Windows 平台为空操作。
func hideWindow(_ *exec.Cmd) {}
