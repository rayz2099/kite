//go:build darwin

package mitm

import (
	"context"
	"strings"
	"testing"
)

func TestResolveAppBundlePath(t *testing.T) {
	t.Parallel()

	existingDirs := map[string]bool{
		"/Applications/Google Chrome.app": true,
		"/Applications/WeChat.app":        true,
		"/System/Applications/Safari.app": true,
	}
	dirExists := func(p string) bool {
		return existingDirs[p]
	}

	cases := []struct {
		name     string
		procName string
		procPath string
		want     string
	}{
		{
			name:     "nested helper extracts outer bundle",
			procName: "Google Chrome Helper (Renderer)",
			procPath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/130/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
			want:     "/Applications/Google Chrome.app",
		},
		{
			name:     "direct binary inside app bundle",
			procName: "Safari",
			procPath: "/System/Applications/Safari.app/Contents/MacOS/Safari",
			want:     "/System/Applications/Safari.app",
		},
		{
			name:     "fallback by stripping helper suffix",
			procName: "WeChatAppEx Helper",
			procPath: "",
			want:     "",
		},
		{
			name:     "helper suffix matches parent app in Applications",
			procName: "Google Chrome Helper",
			procPath: "",
			want:     "/Applications/Google Chrome.app",
		},
		{
			name:     "cli binary without app bundle returns empty",
			procName: "curl",
			procPath: "/usr/bin/curl",
			want:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := resolveAppBundlePath(tc.procName, tc.procPath, dirExists)
			if got != tc.want {
				t.Fatalf("resolveAppBundlePath(%q, %q) = %q, want %q", tc.procName, tc.procPath, got, tc.want)
			}
		})
	}
}

func TestResolveAppIconsSafariAndCache(t *testing.T) {
	t.Parallel()

	targets := map[string]string{
		"Safari": "/System/Applications/Safari.app/Contents/MacOS/Safari",
		"curl":   "/usr/bin/curl",
	}
	icons := ResolveAppIcons(context.Background(), targets)
	safariIcon, ok := icons["Safari"]
	if !ok {
		t.Fatalf("expected Safari icon in result, got keys: %v", icons)
	}
	if !strings.HasPrefix(safariIcon, "data:image/png;base64,") {
		t.Fatalf("unexpected Safari icon prefix: %q", safariIcon[:min(len(safariIcon), 32)])
	}
	if _, hasCurl := icons["curl"]; hasCurl {
		t.Fatalf("did not expect icon for cli binary curl")
	}

	// 二次调用应直接命中内存缓存。
	cachedIcons := ResolveAppIcons(context.Background(), map[string]string{
		"Safari": "/System/Applications/Safari.app/Contents/MacOS/Safari",
	})
	if cachedIcons["Safari"] != safariIcon {
		t.Fatalf("expected cached icon match")
	}
}
