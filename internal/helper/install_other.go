//go:build !darwin && !windows && !linux

package helper

import "context"

// IsInstalled 在不支持的平台上始终返回 false。
func IsInstalled() bool {
	return false
}

// Install 在不支持的平台上显式返回 ErrUnsupportedPlatform。
func Install(_ context.Context, _ string) error {
	return ErrUnsupportedPlatform
}

// Uninstall 在不支持的平台上显式返回 ErrUnsupportedPlatform。
func Uninstall(_ context.Context) error {
	return ErrUnsupportedPlatform
}
