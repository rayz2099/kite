//go:build !darwin

package mitm

import "context"

// ResolveAppIcons 在非 macOS 平台返回空映射，由前端保留分类图标徽章。
func ResolveAppIcons(_ context.Context, _ map[string]string) map[string]string {
	return map[string]string{}
}
