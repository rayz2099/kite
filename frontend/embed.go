package frontend

import (
	"embed"
	"fmt"
	"io/fs"
)

//go:embed all:dist
var rawDist embed.FS

// Dist 返回剥离 dist 前缀后的前端静态资源文件系统，供 mygo WebView 托管页面。
func Dist() (fs.FS, error) {
	sub, err := fs.Sub(rawDist, "dist")
	if err != nil {
		return nil, fmt.Errorf("open embedded frontend dist: %w", err)
	}
	return sub, nil
}
