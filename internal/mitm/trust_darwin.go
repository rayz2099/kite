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

// IsCATrusted 检查 macOS 系统或用户钥匙串是否已信任给定 Kite Root CA。
// 必须传 -L（仅查本地证书）与 -l（表明目标本身是 CA 而非叶证书），否则 macOS 会把 Root CA 当叶证书判失败。
func IsCATrusted(ctx context.Context, certPath string) bool {
	if strings.TrimSpace(certPath) == "" {
		return false
	}
	cmd := exec.CommandContext(ctx, "security", "verify-cert", "-L", "-l", "-c", certPath)
	return cmd.Run() == nil
}

// InstallCATrust 将 Root CA 安装并设为「始终信任（trustRoot）」至 macOS 钥匙串。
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

	// 普通桌面进程不可用 osascript administrator privileges 写 System.keychain，否则 SecTrustSettingsSetTrustSettings
	// 会因处于非交互式 root 会话报 "no user interaction was possible"；直接在当前 Aqua 会话写入用户登录钥匙串即可弹出原生认证。
	userKeychain, err := resolveUserKeychain(ctx)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "security", "add-trusted-cert", "-r", "trustRoot", "-k", userKeychain, certPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("add macOS user trust (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func resolveUserKeychain(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "security", "default-keychain", "-d", "user").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("resolve macOS user keychain (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return parseDefaultKeychainOutput(string(out))
}

func parseDefaultKeychainOutput(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, `"`)
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "", fmt.Errorf("empty macOS user keychain path: %w", ErrInvalidConfig)
	}
	return trimmed, nil
}
