//go:build windows

package helper

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	// WindowsServiceName 为 Windows SCM 注册的 Helper 服务名。
	WindowsServiceName        = "KiteHelper"
	windowsServiceDisplayName = "Kite Helper"
	windowsHelperBinaryName   = "kite-helper.exe"
)

// windowsInstallDir 返回特权 Helper 在 Windows 上的稳定系统目录（%ProgramData%\Kite），
// 避免 LocalSystem 服务引用普通用户目录而出现权限或升级锁定问题。
func windowsInstallDir() string {
	programData := cmp.Or(strings.TrimSpace(os.Getenv("ProgramData")), `C:\ProgramData`)
	return filepath.Join(programData, "Kite")
}

// windowsInstalledBinaryPath 返回 Windows 特权 Helper 的稳定安装路径。
func windowsInstalledBinaryPath() string {
	return filepath.Join(windowsInstallDir(), windowsHelperBinaryName)
}

// IsInstalled 通过 Win32 SCM API 只读查询服务注册状态，避免拉起 sc.exe 导致 GUI 反复闪烁黑窗。
func IsInstalled() bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer func() {
		_ = windows.CloseServiceHandle(scm)
	}()

	namePtr, err := windows.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return false
	}

	svcHandle, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	_ = windows.CloseServiceHandle(svcHandle)
	return true
}

// Install 通过 UAC 提权脚本将 kite-helper.exe 复制到 %ProgramData%\Kite 并注册启动自启动 Windows 服务。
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

	installDir := windowsInstallDir()
	dstBinary := windowsInstalledBinaryPath()
	logsDir := filepath.Join(installDir, "logs")

	if err := runElevatedPowerShell(ctx, func(resultLog string) string {
		return buildInstallPowerShellScript(binaryPath, installDir, dstBinary, logsDir, resultLog)
	}); err != nil {
		return fmt.Errorf("install windows helper: %w", err)
	}
	return nil
}

// Uninstall 通过 UAC 提权脚本停止并删除 Windows Helper 服务注册项及系统目录中的可执行文件。
func Uninstall(ctx context.Context) error {
	dstBinary := windowsInstalledBinaryPath()
	if err := runElevatedPowerShell(ctx, func(resultLog string) string {
		return buildUninstallPowerShellScript(dstBinary, resultLog)
	}); err != nil {
		return fmt.Errorf("uninstall windows helper: %w", err)
	}
	return nil
}

func buildInstallPowerShellScript(srcBinary, installDir, dstBinary, logsDir, resultLog string) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	fmt.Fprintf(&b, "$svcName = %s\n", psSingleQuote(WindowsServiceName))
	fmt.Fprintf(&b, "$displayName = %s\n", psSingleQuote(windowsServiceDisplayName))
	fmt.Fprintf(&b, "$srcBin = %s\n", psSingleQuote(srcBinary))
	fmt.Fprintf(&b, "$installDir = %s\n", psSingleQuote(installDir))
	fmt.Fprintf(&b, "$dstBin = %s\n", psSingleQuote(dstBinary))
	fmt.Fprintf(&b, "$logsDir = %s\n", psSingleQuote(logsDir))
	fmt.Fprintf(&b, "$resultLog = %s\n", psSingleQuote(resultLog))
	b.WriteString(`try {
  New-Item -ItemType Directory -Force -Path $installDir | Out-Null
  New-Item -ItemType Directory -Force -Path $logsDir | Out-Null

  $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
  if ($null -ne $existing) {
    if ($existing.Status -ne 'Stopped') {
      Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 500
    }
    Get-Process -Name 'kite-helper' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    & sc.exe delete $svcName | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
      if ($null -eq (Get-Service -Name $svcName -ErrorAction SilentlyContinue)) {
        break
      }
      Start-Sleep -Milliseconds 250
    }
  }

  Copy-Item -Path $srcBin -Destination $dstBin -Force
  $binPathName = '"' + $dstBin + '"'
  New-Service -Name $svcName -BinaryPathName $binPathName -DisplayName $displayName -StartupType Automatic | Out-Null
  & sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
  Start-Service -Name $svcName
  exit 0
} catch {
  ($_ | Out-String) | Out-File -FilePath $resultLog -Encoding UTF8 -Force
  exit 1
}
`)
	return b.String()
}

func buildUninstallPowerShellScript(dstBinary, resultLog string) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	fmt.Fprintf(&b, "$svcName = %s\n", psSingleQuote(WindowsServiceName))
	fmt.Fprintf(&b, "$dstBin = %s\n", psSingleQuote(dstBinary))
	fmt.Fprintf(&b, "$resultLog = %s\n", psSingleQuote(resultLog))
	b.WriteString(`try {
  $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
  if ($null -ne $existing) {
    if ($existing.Status -ne 'Stopped') {
      Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 500
    }
    Get-Process -Name 'kite-helper' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    & sc.exe delete $svcName | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "sc.exe delete failed with exit code $LASTEXITCODE"
    }
  }
  if (Test-Path -LiteralPath $dstBin) {
    Remove-Item -LiteralPath $dstBin -Force -ErrorAction SilentlyContinue
  }
  exit 0
} catch {
  ($_ | Out-String) | Out-File -FilePath $resultLog -Encoding UTF8 -Force
  exit 1
}
`)
	return b.String()
}

func runElevatedPowerShell(ctx context.Context, buildScript func(resultLog string) string) error {
	// 写入提权脚本与结果日志前确保临时目录存在，避免异常环境导致创建临时文件失败。
	if err := os.MkdirAll(os.TempDir(), 0o700); err != nil {
		return fmt.Errorf("ensure temp dir: %w", err)
	}
	scriptFile, err := os.CreateTemp("", "kite-helper-*.ps1")
	if err != nil {
		return fmt.Errorf("create temp powershell script: %w", err)
	}
	scriptPath := scriptFile.Name()
	defer func() {
		_ = os.Remove(scriptPath)
	}()

	logFile, err := os.CreateTemp("", "kite-helper-install-*.log")
	if err != nil {
		_ = scriptFile.Close()
		return fmt.Errorf("create temp install log: %w", err)
	}
	logPath := logFile.Name()
	_ = logFile.Close()
	defer func() {
		_ = os.Remove(logPath)
	}()

	scriptContent := buildScript(logPath)
	if _, err := scriptFile.WriteString(scriptContent); err != nil {
		_ = scriptFile.Close()
		return fmt.Errorf("write temp powershell script: %w", err)
	}
	if err := scriptFile.Close(); err != nil {
		return fmt.Errorf("close temp powershell script: %w", err)
	}

	launchCmd := fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'; "+
			"$p = Start-Process -FilePath 'powershell.exe' "+
			"-ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',%s) "+
			"-Verb RunAs -WindowStyle Hidden -Wait -PassThru; "+
			"if ($null -eq $p) { exit 1 }; exit $p.ExitCode",
		psSingleQuote(scriptPath),
	)

	cmd := exec.CommandContext(
		ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-Command", launchCmd,
	)
	// Windows GUI 进程拉起 powershell.exe 时必须隐藏控制台窗口，避免黑窗闪现。
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}

	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		detail := readTrimmedFile(logPath)
		outerMsg := strings.TrimSpace(string(out))
		switch {
		case detail != "" && outerMsg != "":
			return fmt.Errorf("elevated powershell (%s; %s): %w", detail, outerMsg, runErr)
		case detail != "":
			return fmt.Errorf("elevated powershell (%s): %w", detail, runErr)
		case outerMsg != "":
			return fmt.Errorf("elevated powershell (%s): %w", outerMsg, runErr)
		default:
			return fmt.Errorf("elevated powershell: %w", runErr)
		}
	}
	return nil
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// PowerShell UTF-8 输出可能带 BOM，去除后便于错误日志展示。
	trimmed := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	return strings.TrimSpace(trimmed)
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
