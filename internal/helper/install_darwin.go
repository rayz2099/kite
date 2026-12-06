//go:build darwin

package helper

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rayz2099/kite/internal/ipc"
)

const (
	// LaunchDaemonLabel 为 macOS launchd 系统级守护进程的唯一标识。
	LaunchDaemonLabel = "top.linran.kite.helper"
	// LaunchDaemonPlistPath 为 Helper LaunchDaemon 配置文件的系统安装路径。
	LaunchDaemonPlistPath = "/Library/LaunchDaemons/top.linran.kite.helper.plist"
	// InstalledBinaryDir 为 macOS 特权 Helper 的稳定安装目录，避免 LaunchDaemon 引用易失的开发或 .app 路径。
	InstalledBinaryDir = "/Library/Application Support/top.linran.kite"
	// InstalledBinaryPath 为 macOS 特权 Helper 的稳定安装二进制路径。
	InstalledBinaryPath = "/Library/Application Support/top.linran.kite/kite-helper"
	launchDaemonStdoutLog = "/var/log/kite-helper.log"
	launchDaemonStderrLog = "/var/log/kite-helper.err.log"
)

// LaunchDaemonPlist 生成 macOS LaunchDaemon plist 配置，用于注册随系统启动且保活的 root Helper。
func LaunchDaemonPlist(binaryPath, socketAddr string) ([]byte, error) {
	if binaryPath == "" {
		return nil, errors.New("launch daemon plist: empty binary path")
	}
	if !filepath.IsAbs(binaryPath) {
		return nil, fmt.Errorf("launch daemon plist: binary path %q must be absolute", binaryPath)
	}

	resolvedSocket := cmp.Or(socketAddr, ipc.DefaultEndpoint)
	escapedBin, err := xmlEscapeString(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("escape binary path: %w", err)
	}
	escapedSock, err := xmlEscapeString(resolvedSocket)
	if err != nil {
		return nil, fmt.Errorf("escape socket path: %w", err)
	}
	escapedWorkDir, err := xmlEscapeString(InstalledBinaryDir)
	if err != nil {
		return nil, fmt.Errorf("escape working directory: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n")
	buf.WriteString("<dict>\n")
	buf.WriteString("\t<key>Label</key>\n")
	buf.WriteString("\t<string>" + LaunchDaemonLabel + "</string>\n")
	buf.WriteString("\t<key>WorkingDirectory</key>\n")
	buf.WriteString("\t<string>" + escapedWorkDir + "</string>\n")
	buf.WriteString("\t<key>ProgramArguments</key>\n")
	buf.WriteString("\t<array>\n")
	buf.WriteString("\t\t<string>" + escapedBin + "</string>\n")
	buf.WriteString("\t\t<string>helper</string>\n")
	buf.WriteString("\t\t<string>--socket</string>\n")
	buf.WriteString("\t\t<string>" + escapedSock + "</string>\n")
	buf.WriteString("\t</array>\n")
	buf.WriteString("\t<key>RunAtLoad</key>\n")
	buf.WriteString("\t<true/>\n")
	buf.WriteString("\t<key>KeepAlive</key>\n")
	buf.WriteString("\t<true/>\n")
	buf.WriteString("\t<key>StandardOutPath</key>\n")
	buf.WriteString("\t<string>" + launchDaemonStdoutLog + "</string>\n")
	buf.WriteString("\t<key>StandardErrorPath</key>\n")
	buf.WriteString("\t<string>" + launchDaemonStderrLog + "</string>\n")
	buf.WriteString("</dict>\n")
	buf.WriteString("</plist>\n")

	return buf.Bytes(), nil
}

// IsInstalled 通过检查 LaunchDaemon plist 与稳定安装路径的 Helper 二进制是否同时存在，判断 macOS Helper 是否已安装。
func IsInstalled() bool {
	if _, err := os.Stat(LaunchDaemonPlistPath); err != nil {
		return false
	}
	_, err := os.Stat(InstalledBinaryPath)
	return err == nil
}

// Install 通过单次 macOS 原生授权弹窗将 Helper 复制到系统稳定路径、写入 LaunchDaemon plist 并引导 launchctl 启动。
func Install(ctx context.Context, binaryPath string) error {
	if binaryPath == "" {
		return errors.New("install helper: empty binary path")
	}
	if !filepath.IsAbs(binaryPath) {
		return fmt.Errorf("install helper: binary path %q must be absolute", binaryPath)
	}
	info, err := os.Stat(binaryPath)
	if err != nil || info.IsDir() {
		return fmt.Errorf("install helper: source binary %q not accessible", binaryPath)
	}

	// LaunchDaemon 始终指向系统稳定路径，避免引用 .mygo/dev 等随时会被覆盖或清理的临时路径。
	plistData, err := LaunchDaemonPlist(InstalledBinaryPath, ipc.DefaultEndpoint)
	if err != nil {
		return fmt.Errorf("install helper: %w", err)
	}

	tmpPath, err := writeTempPlist(plistData)
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	shellCmd := buildInstallShellCommand(binaryPath, tmpPath)
	if err := runAdminShellScript(ctx, shellCmd); err != nil {
		return fmt.Errorf("install helper: %w", err)
	}
	return nil
}

// writeTempPlist 将 LaunchDaemon plist 写入临时文件；写入前先确保临时目录存在，
// 避免进程继承已被清理的 TMPDIR 时创建临时文件失败。
func writeTempPlist(plistData []byte) (string, error) {
	if err := os.MkdirAll(os.TempDir(), 0o700); err != nil {
		return "", fmt.Errorf("ensure temp dir: %w", err)
	}
	tmpFile, err := os.CreateTemp("", "kite-helper-*.plist")
	if err != nil {
		return "", fmt.Errorf("create temp plist: %w", err)
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(plistData); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write temp plist: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close temp plist: %w", err)
	}
	return tmpPath, nil
}

// Uninstall 通过 macOS 原生授权弹窗停用 LaunchDaemon 并清理 plist、已安装二进制与 Socket 文件。
func Uninstall(ctx context.Context) error {
	serviceTarget := "system/" + LaunchDaemonLabel
	quotedPlist := shellSingleQuote(LaunchDaemonPlistPath)
	quotedBin := shellSingleQuote(InstalledBinaryPath)
	quotedSock := shellSingleQuote(ipc.DefaultEndpoint)

	shellCmd := strings.Join([]string{
		fmt.Sprintf("(launchctl bootout %s 2>/dev/null || true)", serviceTarget),
		fmt.Sprintf("rm -f %s %s %s", quotedPlist, quotedBin, quotedSock),
	}, " && ")

	if err := runAdminShellScript(ctx, shellCmd); err != nil {
		return fmt.Errorf("uninstall helper: %w", err)
	}
	return nil
}

func buildInstallShellCommand(srcBinary, tmpPlist string) string {
	quotedDir := shellSingleQuote(InstalledBinaryDir)
	quotedSrc := shellSingleQuote(srcBinary)
	quotedBin := shellSingleQuote(InstalledBinaryPath)
	quotedTmp := shellSingleQuote(tmpPlist)
	quotedPlist := shellSingleQuote(LaunchDaemonPlistPath)
	serviceTarget := "system/" + LaunchDaemonLabel

	return strings.Join([]string{
		fmt.Sprintf("install -d -m 0755 -o root -g wheel %s", quotedDir),
		fmt.Sprintf("install -m 0755 -o root -g wheel %s %s", quotedSrc, quotedBin),
		fmt.Sprintf("install -m 0644 -o root -g wheel %s %s", quotedTmp, quotedPlist),
		fmt.Sprintf("(launchctl bootout %s 2>/dev/null || true)", serviceTarget),
		fmt.Sprintf("launchctl bootstrap system %s", quotedPlist),
	}, " && ")
}

func runAdminShellScript(ctx context.Context, shellCmd string) error {
	escaped := escapeAppleScriptString(shellCmd)
	appleScript := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escaped)

	cmd := exec.CommandContext(ctx, "osascript", "-e", appleScript)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("osascript (%s): %w", msg, err)
		}
		return fmt.Errorf("osascript: %w", err)
	}
	return nil
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func escapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
