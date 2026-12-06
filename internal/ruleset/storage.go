package ruleset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// cacheMetadata 独立持久化各规则集的同步时间戳，避免用户保存配置时意外覆盖同步记录。
type cacheMetadata struct {
	UpdatedAt map[string]time.Time `json:"updatedAt"`
}

// writeFileAtomic 通过同目录临时文件 + Sync + Rename 原子落盘，防止进程崩溃导致半截规则集文件损坏。
func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".ruleset-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", targetPath, err)
	}
	cleanup = false
	return nil
}

// writeJSONAtomic 将结构体格式化为带缩进的 JSON 并原子写入目标路径。
func writeJSONAtomic(targetPath string, payload any) error {
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json for %s: %w", targetPath, err)
	}
	raw = append(raw, '\n')
	return writeFileAtomic(targetPath, raw, 0o644)
}

// statNonEmptyFile 判断本地缓存文件是否存在且为非空常规文件，返回文件体积与修改时间。
func statNonEmptyFile(path string) (int64, time.Time, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 {
		return 0, time.Time{}, false
	}
	return info.Size(), info.ModTime().UTC(), true
}

// customCacheFileName 为远程自定义规则集生成稳定的本地缓存文件名，按格式附加规范扩展名。
func customCacheFileName(cs CustomRuleSet) string {
	ext := ".json"
	if cs.Format == FormatBinary {
		ext = ".srs"
	}
	return "custom-" + cs.Tag + ext
}
