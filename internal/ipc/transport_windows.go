//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/tailscale/go-winio"
)

// DefaultEndpoint 为 Windows 平台 Helper 的标准 Named Pipe 命名端点。
const DefaultEndpoint = `\\.\pipe\kite-helper`

const (
	windowsPipePrefix = `\\.\pipe\`
	// windowsPipeSDDL 允许 LocalSystem 与 Administrators 完全控制，并允许已认证本地用户读写以连接特权 Helper。
	windowsPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
)

// Listen 在 Windows 上监听本地控制端点；Named Pipe 路径使用 winio 并附加安全描述符，其它地址使用本机 TCP。
func Listen(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}
	if strings.HasPrefix(addr, windowsPipePrefix) {
		pipeCfg := &winio.PipeConfig{
			SecurityDescriptor: windowsPipeSDDL,
		}
		ln, err := winio.ListenPipe(addr, pipeCfg)
		if err != nil {
			return nil, fmt.Errorf("listen windows named pipe %q: %w", addr, err)
		}
		return ln, nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen windows ipc: %w", err)
	}
	return ln, nil
}

// DialContext 在 Windows 上连接本地控制端点，Named Pipe 与 TCP 路径与 Listen 保持一一对应。
func DialContext(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		return nil, ErrEmptyEndpoint
	}
	if strings.HasPrefix(addr, windowsPipePrefix) {
		conn, err := winio.DialPipeContext(ctx, addr)
		if err != nil {
			return nil, fmt.Errorf("dial windows named pipe %q: %w", addr, err)
		}
		return conn, nil
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial windows ipc: %w", err)
	}
	return conn, nil
}
