package resources

import _ "embed"

// TrayIconPNG 内嵌透明背景单色菜单栏模板图标，供 macOS 菜单栏按明暗外观自动着色。
//
//go:embed tray-icon.png
var TrayIconPNG []byte
