//go:build darwin

package mitm

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const systemKeychainPath = "/Library/Keychains/System.keychain"

// IsCATrusted 检查 macOS 系统钥匙串或策略链是否已信任给定 Kite Root CA。
func IsCATrusted(ctx context.Context, certPath string) bool {
	if strings.TrimSpace(certPath) == "" {
		return false
	}
	cmd := exec.CommandContext(ctx, "security", "verify-cert", "-c", certPath)
	return cmd.Run() == nil
}

// InstallCATrust 将 Root CA 安装并设为「始终信任（trustRoot）」至 macOS System Keychain。
func InstallCATrust(ctx context.Context, certPath string) error {
	if strings.TrimSpace(certPath) == "" {
		return fmt.Errorf("empty ca path: %w", ErrInvalidConfig)
	}
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", systemKeychainPath, certPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("add macOS system trust (%s): %w", strings.TrimSpace(string(out)), err)
		}
		return nil
	}

	appleScript := `
on run argv
  set caPath to quoted form of (item 1 of argv)
  do shell script "security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " & caPath with administrator privileges
end run
`
	cmd := exec.CommandContext(ctx, "osascript", "-", certPath)
	cmd.Stdin = strings.NewReader(appleScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("authorize macOS root ca trust (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
