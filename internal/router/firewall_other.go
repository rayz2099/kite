//go:build !linux

package router

import (
	"context"
	"errors"
)

var errUnsupportedOS = errors.New("router firewall operations are only supported on linux")

// ApplyTProxy 在非 Linux 平台返回不支持错误，便于跨平台编译与单元测试。
func ApplyTProxy(_ context.Context, _ string, _ int) error {
	return errUnsupportedOS
}

// CleanupTProxy 在非 Linux 平台为空操作。
func CleanupTProxy(_ context.Context) error {
	return nil
}

// ApplyDNSRedirect 在非 Linux 平台返回不支持错误。
func ApplyDNSRedirect(_ context.Context, _ int) error {
	return errUnsupportedOS
}

// CleanupDNSRedirect 在非 Linux 平台为空操作。
func CleanupDNSRedirect(_ context.Context) error {
	return nil
}

// TuneKernelBuffers 在非 Linux 平台为空操作。
func TuneKernelBuffers(_ context.Context) error {
	return nil
}

// LoadCNIPSet 在非 Linux 平台返回不支持错误。
func LoadCNIPSet(_ context.Context, _ string) (int, error) {
	return 0, errUnsupportedOS
}
