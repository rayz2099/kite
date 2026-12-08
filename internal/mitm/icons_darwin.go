//go:build darwin

package mitm

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const iconExtractTimeout = 3 * time.Second

// jxaExtractIconsScript 通过 AppKit NSWorkspace.iconForFile 批量提取 .app 图标并缩放为 40x40 PNG Data URL，避免依赖 CGO 或导出大图。
const jxaExtractIconsScript = `ObjC.import("AppKit");
function run(argv) {
  const paths = JSON.parse(argv[0] || "[]");
  const ws = $.NSWorkspace.sharedWorkspace;
  const size = 40;
  const out = {};
  for (let i = 0; i < paths.length; i++) {
    const p = paths[i];
    try {
      const img = ws.iconForFile(p);
      if (!img || img.isNil()) continue;
      const rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
        null, size, size, 8, 4, true, false, $.NSCalibratedRGBColorSpace, 0, 0
      );
      const gfx = $.NSGraphicsContext.graphicsContextWithBitmapImageRep(rep);
      $.NSGraphicsContext.saveGraphicsState;
      $.NSGraphicsContext.setCurrentContext(gfx);
      img.drawInRectFromRectOperationFraction($.NSMakeRect(0, 0, size, size), $.NSZeroRect, $.NSCompositingOperationSourceOver, 1.0);
      $.NSGraphicsContext.restoreGraphicsState;
      const png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
      if (png && !png.isNil()) {
        out[p] = "data:image/png;base64," + ObjC.unwrap(png.base64EncodedStringWithOptions(0));
      }
    } catch (e) {}
  }
  return JSON.stringify(out);
}`

var (
	appIconCache      sync.Map // bundlePath -> string (data URL)
	iconExtractorFunc = extractMacOSAppIcons
)

// ResolveAppIcons 根据进程名与可执行路径映射，批量解析 macOS 系统应用图标（返回 processName -> PNG Data URL）。
func ResolveAppIcons(ctx context.Context, targets map[string]string) map[string]string {
	out := make(map[string]string)
	if len(targets) == 0 {
		return out
	}

	nameToBundle := make(map[string]string, len(targets))
	missingSet := make(map[string]struct{})
	var missingBundles []string

	for name, procPath := range targets {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		bundle := resolveAppBundlePath(name, procPath, isExistingDir)
		if bundle == "" {
			continue
		}
		nameToBundle[name] = bundle
		if cached, ok := appIconCache.Load(bundle); ok {
			if dataURL, valid := cached.(string); valid && dataURL != "" {
				out[name] = dataURL
			}
			continue
		}
		if _, seen := missingSet[bundle]; !seen {
			missingSet[bundle] = struct{}{}
			missingBundles = append(missingBundles, bundle)
		}
	}

	if len(missingBundles) > 0 {
		extracted := iconExtractorFunc(ctx, missingBundles)
		for bundle, dataURL := range extracted {
			if dataURL != "" {
				appIconCache.Store(bundle, dataURL)
			}
		}
	}

	for name, bundle := range nameToBundle {
		if _, already := out[name]; already {
			continue
		}
		if cached, ok := appIconCache.Load(bundle); ok {
			if dataURL, valid := cached.(string); valid && dataURL != "" {
				out[name] = dataURL
			}
		}
	}
	return out
}

func resolveAppBundlePath(name, procPath string, dirExists func(string) bool) string {
	if bundle := extractOuterAppBundle(procPath); bundle != "" && dirExists(bundle) {
		return bundle
	}
	baseName := stripHelperSuffix(strings.TrimSpace(name))
	if baseName == "" {
		return ""
	}
	for _, root := range appSearchRoots() {
		candidate := filepath.Join(root, baseName+".app")
		if dirExists(candidate) {
			return candidate
		}
	}
	return ""
}

// extractOuterAppBundle 从包含嵌套 Helper.app 的路径中截取最外层 .app Bundle 路径，确保 Helper 子进程继承宿主 App 图标。
func extractOuterAppBundle(procPath string) string {
	clean := filepath.Clean(strings.TrimSpace(procPath))
	if clean == "." || clean == "" {
		return ""
	}
	lower := strings.ToLower(clean)
	if idx := strings.Index(lower, ".app/"); idx >= 0 {
		return clean[:idx+len(".app")]
	}
	if strings.HasSuffix(lower, ".app") {
		return clean
	}
	return ""
}

func stripHelperSuffix(name string) string {
	if idx := strings.Index(name, " Helper"); idx > 0 {
		return strings.TrimSpace(name[:idx])
	}
	return name
}

func appSearchRoots() []string {
	roots := []string{
		"/Applications",
		"/System/Applications",
		"/System/Applications/Utilities",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	return roots
}

func isExistingDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func extractMacOSAppIcons(ctx context.Context, bundlePaths []string) map[string]string {
	payload, err := json.Marshal(bundlePaths)
	if err != nil {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, iconExtractTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "osascript", "-l", "JavaScript", "-e", jxaExtractIconsScript, string(payload))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil
	}
	out := make(map[string]string)
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &out); err != nil {
		return nil
	}
	return out
}
