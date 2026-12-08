//go:build windows

package mitm

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// IsCATrusted 通过 Windows certutil 查询本机 Root 证书库中是否已存在 Kite Root CA。
func IsCATrusted(ctx context.Context, _ string) bool {
	cmd := exec.CommandContext(ctx, "certutil", "-verifystore", "Root", rootCACommonName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

// InstallCATrust 使用 certutil 将 Kite Root CA 导入当前用户的 Root 受信任根证书存储。
func InstallCATrust(ctx context.Context, certPath string) error {
	if strings.TrimSpace(certPath) == "" {
		return fmt.Errorf("empty ca path: %w", ErrInvalidConfig)
	}
	cmd := exec.CommandContext(ctx, "certutil", "-user", "-addstore", "-f", "Root", certPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install windows root ca (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
