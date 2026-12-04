//go:build unix

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// DefaultEndpoint 为 macOS/Unix 平台 Helper 的默认 Unix Domain Socket 路径。
const DefaultEndpoint = "/var/run/kite-helper.sock"

const unixSocketMode os.FileMode = 0o666

// Listen 在指定 Unix Socket 路径创建监听器，先清理残留文件并放宽权限以便普通权限 GUI 连接 root Helper。
func Listen(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}

	dir := filepath.Dir(addr)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}

	if err := os.Remove(addr); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}

	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket: %w", err)
	}

	if err := os.Chmod(addr, unixSocketMode); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}

	return ln, nil
}

// DialContext 通过 Unix Domain Socket 连接到本地 Helper 进程。
func DialContext(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, fmt.Errorf("dial unix socket: %w", err)
	}
	return conn, nil
}
