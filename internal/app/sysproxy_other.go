//go:build !linux

package app

import "context"

func newDefaultSystemProxyController() SystemProxyController {
	return systemProxyControllerFunc(applySystemProxy)
}

// applySystemProxy 在 macOS 与 Windows 上保持空操作，由 sing-box Core 的 mixed.set_system_proxy 负责管理。
func applySystemProxy(_ context.Context, _ bool, _ string, _ int) error {
	return nil
}
