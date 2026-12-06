//go:build linux

package app

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// applyDownloadedUpdate 在 Linux 上通过 pkexec 提权安装新版本 .rpm 或 .deb 安装包。
func applyDownloadedUpdate(ctx context.Context, installerPath, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	args, err := linuxInstallerArgs(installerPath)
	if err != nil {
		return err
	}

	cmd := exec.Command("pkexec", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch linux installer: %w", err)
	}
	return nil
}

// linuxInstallerArgs 根据安装包后缀构造 pkexec 下游安装命令参数。
func linuxInstallerArgs(installerPath string) ([]string, error) {
	lower := strings.ToLower(strings.TrimSpace(installerPath))
	switch {
	case strings.HasSuffix(lower, ".rpm"):
		return []string{"rpm", "-Uvh", "--replacepkgs", installerPath}, nil
	case strings.HasSuffix(lower, ".deb"):
		return []string{"dpkg", "-i", installerPath}, nil
	default:
		return nil, fmt.Errorf("unsupported linux installer %q: %w", installerPath, ErrUnsupportedOS)
	}
}
