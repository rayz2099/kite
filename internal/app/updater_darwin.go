//go:build darwin

package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const defaultDarwinAppPath = "/Applications/Kite.app"

const darwinDirectInstallScript = `
set -eu
PID="$1"
DMG="$2"
TARGET="$3"
WORK_DIR="$4"
MNT="$WORK_DIR/mnt"

cleanup() {
  hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 30 ]; do
  sleep 0.2
  i=$((i + 1))
done

mkdir -p "$MNT"
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$DMG" >/dev/null

SRC="$MNT/Kite.app"
if [ ! -d "$SRC" ]; then
  for candidate in "$MNT"/*.app; do
    if [ -d "$candidate" ]; then
      SRC="$candidate"
      break
    fi
  done
fi
if [ ! -d "$SRC" ]; then
  exit 1
fi

rm -rf "$TARGET"
ditto "$SRC" "$TARGET"
hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
rm -rf "$WORK_DIR"
trap - EXIT
cd /
if [ -n "${TMPDIR:-}" ] && [ ! -d "$TMPDIR" ]; then
  unset TMPDIR
fi
open -n "$TARGET"
`

const darwinAdminInstallScript = `
set -eu
PID="$1"
DMG="$2"
TARGET="$3"
WORK_DIR="$4"
MNT="$WORK_DIR/mnt"

cleanup() {
  hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 30 ]; do
  sleep 0.2
  i=$((i + 1))
done

mkdir -p "$MNT"
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$DMG" >/dev/null

SRC="$MNT/Kite.app"
if [ ! -d "$SRC" ]; then
  for candidate in "$MNT"/*.app; do
    if [ -d "$candidate" ]; then
      SRC="$candidate"
      break
    fi
  done
fi
if [ ! -d "$SRC" ]; then
  exit 1
fi

osascript - "$SRC" "$TARGET" <<'APPLESCRIPT'
on run argv
  set srcApp to quoted form of (item 1 of argv)
  set dstApp to quoted form of (item 2 of argv)
  do shell script "rm -rf " & dstApp & " && ditto " & srcApp & " " & dstApp with administrator privileges
end run
APPLESCRIPT

hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
rm -rf "$WORK_DIR"
trap - EXIT
cd /
if [ -n "${TMPDIR:-}" ] && [ ! -d "$TMPDIR" ]; then
  unset TMPDIR
fi
open -n "$TARGET"
`

// applyDownloadedUpdate 在 macOS 上启动脱离父进程会话的更新脚本：等待主进程退出、挂载 DMG、替换 .app Bundle 并重新拉起应用。
func applyDownloadedUpdate(ctx context.Context, installerPath, currentExecPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	targetApp := resolveDarwinAppBundle(currentExecPath)
	workDir := filepath.Dir(installerPath)
	script := darwinDirectInstallScript
	if !isDarwinInstallWritable(targetApp) {
		// 显式前置检测目标目录可写性，仅在无写权限时拉起 macOS 管理员授权对话框。
		script = darwinAdminInstallScript
	}

	pidStr := strconv.Itoa(os.Getpid())
	cmd := exec.Command("/bin/sh", "-c", script, "_", pidStr, installerPath, targetApp, workDir)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch darwin updater: %w", err)
	}
	return nil
}

// resolveDarwinAppBundle 根据当前可执行文件路径推导待替换的 .app 包位置；开发态 .mygo/dev 路径统一定位到 /Applications/Kite.app。
func resolveDarwinAppBundle(currentExecPath string) string {
	cleaned := filepath.Clean(strings.TrimSpace(currentExecPath))
	if cleaned == "" {
		return defaultDarwinAppPath
	}

	execDir := filepath.Dir(cleaned)
	contentsDir := filepath.Dir(execDir)
	if filepath.Base(execDir) == "MacOS" && filepath.Base(contentsDir) == "Contents" {
		bundlePath := filepath.Dir(contentsDir)
		slashPath := filepath.ToSlash(bundlePath)
		if strings.HasSuffix(bundlePath, ".app") && !strings.Contains(slashPath, "/.mygo/dev/") {
			return bundlePath
		}
	}
	return defaultDarwinAppPath
}

// isDarwinInstallWritable 通过探针文件显式检查目标安装父目录（及已存在的 .app 目录）是否对当前用户可写。
func isDarwinInstallWritable(targetApp string) bool {
	parentDir := filepath.Dir(targetApp)
	if !canCreateTempFile(parentDir) {
		return false
	}
	info, err := os.Stat(targetApp)
	if err == nil && info.IsDir() {
		return canCreateTempFile(targetApp)
	}
	return true
}

func canCreateTempFile(dir string) bool {
	f, err := os.CreateTemp(dir, ".kite-write-probe-*")
	if err != nil {
		return false
	}
	probePath := f.Name()
	_ = f.Close()
	_ = os.Remove(probePath)
	return true
}
