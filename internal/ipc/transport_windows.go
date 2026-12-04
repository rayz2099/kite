//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// DefaultEndpoint 为 Windows 平台 Helper 的标准 Named Pipe 命名端点。
const DefaultEndpoint = `\\.\pipe\kite-helper`

const windowsPipePrefix = `\\.\pipe\`

// Listen 在 Windows 上监听本地控制端点。
// 当前 go.mod 未直接引入 github.com/Microsoft/go-winio，因此暂通过标准库 net.Listen("tcp", addr)
// 承载本机回环通信；若传入 Named Pipe 路径则显式报错，待引入 go-winio 后切换为原生 Named Pipe。
func Listen(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}
	if strings.HasPrefix(addr, windowsPipePrefix) {
		return nil, fmt.Errorf("listen windows named pipe %q requires github.com/Microsoft/go-winio: %w", addr, ErrUnsupportedTransport)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen windows ipc: %w", err)
	}
	return ln, nil
}

// DialContext 在 Windows 上连接本地控制端点，约束与 Listen 一致以避免静默回退。
func DialContext(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}
	if strings.HasPrefix(addr, windowsPipePrefix) {
		return nil, fmt.Errorf("dial windows named pipe %q requires github.com/Microsoft/go-winio: %w", addr, ErrUnsupportedTransport)
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial windows ipc: %w", err)
	}
	return conn, nil
}
