//go:build windows

package helper

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	// WindowsServiceName 为 Windows SCM 注册的 Helper 服务名。
	WindowsServiceName        = "KiteHelper"
	windowsServiceDisplayName = "Kite Helper"
)

// IsInstalled 通过 sc.exe 查询 Windows Service 是否已注册。
func IsInstalled() bool {
	cmd := exec.Command("sc.exe", "query", WindowsServiceName)
	return cmd.Run() == nil
}

// Install 通过 sc.exe 注册并启动自启动的 Windows Helper 服务。
func Install(ctx context.Context, binaryPath string) error {
	if binaryPath == "" {
		return errors.New("install helper: empty binary path")
	}

	binArg := fmt.Sprintf(`"%s" helper`, binaryPath)
	createArgs := []string{
		"create",
		WindowsServiceName,
		"binPath=", binArg,
		"start=", "auto",
		"DisplayName=", windowsServiceDisplayName,
	}
	if err := runSC(ctx, createArgs...); err != nil {
		return fmt.Errorf("create windows service: %w", err)
	}

	if err := runSC(ctx, "start", WindowsServiceName); err != nil {
		return fmt.Errorf("start windows service: %w", err)
	}
	return nil
}

// Uninstall 停止并删除 Windows Helper 服务注册项。
func Uninstall(ctx context.Context) error {
	_ = runSC(ctx, "stop", WindowsServiceName)
	if err := runSC(ctx, "delete", WindowsServiceName); err != nil {
		return fmt.Errorf("delete windows service: %w", err)
	}
	return nil
}

func runSC(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "sc.exe", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("sc.exe (%s): %w", msg, err)
		}
		return fmt.Errorf("sc.exe: %w", err)
	}
	return nil
}
