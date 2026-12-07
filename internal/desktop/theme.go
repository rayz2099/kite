package desktop

import (
	"strings"

	"github.com/egoist/mygo"
)

// ToThemeSource 将持久化主题字符串映射为 mygo 原生主题枚举。
func ToThemeSource(theme string) mygo.ThemeSource {
	switch strings.ToLower(strings.TrimSpace(theme)) {
	case "light":
		return mygo.ThemeLight
	case "dark":
		return mygo.ThemeDark
	default:
		return mygo.ThemeSystem
	}
}
