//go:build linux

package mitm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	fedoraAnchorPath = "/etc/pki/ca-trust/source/anchors/kite-root-ca.crt"
	debianAnchorPath = "/usr/local/share/ca-certificates/kite-root-ca.crt"
)

// IsCATrusted 通过比对系统信任锚目录中的 SHA-256 检查 Kite Root CA 是否已安装。
func IsCATrusted(_ context.Context, certPath string) bool {
	want, err := fileSHA256(certPath)
	if err != nil {
		return false
	}
	for _, candidate := range []string{fedoraAnchorPath, debianAnchorPath} {
		if got, err := fileSHA256(candidate); err == nil && got == want {
			return true
		}
	}
	return false
}

// InstallCATrust 将 Kite Root CA 安装至 Linux 系统信任库（兼容 Fedora/RHEL 与 Debian/Ubuntu）。
func InstallCATrust(ctx context.Context, certPath string) error {
	if strings.TrimSpace(certPath) == "" {
		return fmt.Errorf("empty ca path: %w", ErrInvalidConfig)
	}
	shellCmd := buildLinuxTrustCommand(certPath)
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, "sh", "-c", shellCmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("install linux ca trust (%s): %w", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, "pkexec", "--disable-internal-agent", "sh", "-c", shellCmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pkexec linux ca trust (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func buildLinuxTrustCommand(certPath string) string {
	quoted := shellQuote(certPath)
	return fmt.Sprintf(
		"if command -v update-ca-trust >/dev/null 2>&1; then install -d /etc/pki/ca-trust/source/anchors && install -m 0644 %s %s && update-ca-trust extract; "+
			"elif command -v update-ca-certificates >/dev/null 2>&1; then install -d /usr/local/share/ca-certificates && install -m 0644 %s %s && update-ca-certificates; "+
			"else echo 'neither update-ca-trust nor update-ca-certificates found' >&2; exit 1; fi",
		quoted, shellQuote(fedoraAnchorPath),
		quoted, shellQuote(debianAnchorPath),
	)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
