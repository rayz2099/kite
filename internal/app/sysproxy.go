package app

import "context"

const defaultSystemProxyHost = "127.0.0.1"

// SystemProxyController 抽象桌面用户会话内的系统代理设置能力。
// Linux 下特权 Helper 无法替桌面用户修改系统代理，因此由非特权 GUI 进程通过该接口接管；其他平台由 sing-box Core 自身处理。
type SystemProxyController interface {
	Apply(ctx context.Context, enabled bool, host string, port int) error
}

type systemProxyControllerFunc func(ctx context.Context, enabled bool, host string, port int) error

func (fn systemProxyControllerFunc) Apply(ctx context.Context, enabled bool, host string, port int) error {
	return fn(ctx, enabled, host, port)
}
