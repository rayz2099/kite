//go:build !darwin && !linux && !windows

package mitm

import (
	"context"
	"errors"
)

// IsCATrusted 在未适配的系统上固定返回 false。
func IsCATrusted(_ context.Context, _ string) bool {
	return false
}

// InstallCATrust 在未适配的系统上显式返回错误。
func InstallCATrust(_ context.Context, _ string) error {
	return errors.New("ca trust installation unsupported on this os")
}
