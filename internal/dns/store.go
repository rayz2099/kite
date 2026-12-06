package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const dnsFileName = "dns.json"

// Store 负责 DNS 配置在本地 dataDir/dns.json 中的并发安全原子持久化。
type Store struct {
	mu      sync.Mutex
	dataDir string
}

// NewStore 初始化 DNS 配置存储目录，确保目标根目录可写。
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, fmt.Errorf("init dns store: %w", ErrInvalidStoreDir)
	}
	if err := os.MkdirAll(trimmed, 0o755); err != nil {
		return nil, fmt.Errorf("create dns store dir %s: %w", trimmed, err)
	}
	return &Store{dataDir: trimmed}, nil
}

// Load 读取已保存的 DNS 配置；首次启动尚未落盘时返回默认配置。
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := filepath.Join(s.dataDir, dnsFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("read dns config: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode dns config: %w", err)
	}
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate loaded dns config: %w", err)
	}
	return norm, nil
}

// Save 校验并以临时文件重命名的方式原子写入 DNS 配置。
func (s *Store) Save(cfg Config) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate dns config: %w", err)
	}

	encoded, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return Config{}, fmt.Errorf("encode dns config: %w", err)
	}
	encoded = append(encoded, '\n')

	target := filepath.Join(s.dataDir, dnsFileName)
	if err := writeFileAtomic(target, encoded); err != nil {
		return Config{}, fmt.Errorf("write dns config: %w", err)
	}
	return norm, nil
}

// writeFileAtomic 通过同目录临时文件 + Rename 避免崩溃或并发写入留下损坏配置。
func writeFileAtomic(target string, data []byte) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".dns-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}
