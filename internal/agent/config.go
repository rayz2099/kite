package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// DefaultHTTPPort 为本机 Streamable HTTP MCP 监听的默认端口（仅绑定 127.0.0.1）。
	DefaultHTTPPort = 18923
	// DefaultMaxBodyBytes 限制 MCP 返回给 Agent 的单条 HTTP/gRPC Body 最大字节数（16 KB），防止超大响应撑爆上下文。
	DefaultMaxBodyBytes = 16384
	minBodyBytes        = 1024
	maxBodyBytesLimit   = 262144
	configFileName      = "agent.json"
)

var (
	// ErrInvalidConfigDir 表示初始化 Agent 配置存储时传入了空目录路径。
	ErrInvalidConfigDir = errors.New("agent: invalid store directory")
	// ErrInvalidHTTPPort 表示配置了超出 TCP 合法范围的本地 HTTP MCP 监听端口。
	ErrInvalidHTTPPort = errors.New("agent: invalid http port (must be 1024..65535)")
)

// Config 描述外部 Agent 接入 Kite 的本地服务开关、鉴权 Token 与安全脱敏策略。
type Config struct {
	HTTPEnabled   bool   `json:"httpEnabled"`
	HTTPPort      int    `json:"httpPort"`
	AuthToken     string `json:"authToken"`
	ReadOnly      bool   `json:"readOnly"`
	RedactHeaders bool   `json:"redactHeaders"`
	MaxBodyBytes  int    `json:"maxBodyBytes"`
}

// DefaultConfig 返回开箱即用的安全默认配置：默认关闭 HTTP 监听、开启敏感头脱敏、限制单条 Body 体积。
func DefaultConfig() Config {
	return Config{
		HTTPEnabled:   false,
		HTTPPort:      DefaultHTTPPort,
		AuthToken:     "",
		ReadOnly:      false,
		RedactHeaders: true,
		MaxBodyBytes:  DefaultMaxBodyBytes,
	}
}

// Store 负责 Agent 配置在 dataDir/agent.json 中的并发安全读写与随机 Bearer Token 持久化。
type Store struct {
	mu      sync.Mutex
	dataDir string
}

// NewStore 创建基于指定数据目录的 Agent 配置存储。
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, ErrInvalidConfigDir
	}
	if err := os.MkdirAll(trimmed, 0o755); err != nil {
		return nil, fmt.Errorf("create agent store dir %s: %w", trimmed, err)
	}
	return &Store{dataDir: trimmed}, nil
}

// DataDir 返回当前存储根目录路径。
func (s *Store) DataDir() string {
	return s.dataDir
}

// Load 读取已保存的 Agent 配置；若首次运行尚未落盘或缺少 AuthToken，则自动生成随机 Token 并持久化（0o600）。
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

// Save 校验并原子写入 Agent 配置，确保保留或补齐合法 Token 与端口范围。
func (s *Store) Save(cfg Config) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(cfg)
}

// RotateToken 轮换本地 HTTP MCP 使用的随机 Bearer Token 并立即落盘，使旧令牌失效。
func (s *Store) RotateToken() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.loadLocked()
	if err != nil {
		return Config{}, err
	}
	tok, err := generateToken()
	if err != nil {
		return Config{}, err
	}
	cfg.AuthToken = tok
	return s.saveLocked(cfg)
}

func (s *Store) loadLocked() (Config, error) {
	path := filepath.Join(s.dataDir, configFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("read agent config: %w", err)
		}
		cfg := DefaultConfig()
		tok, genErr := generateToken()
		if genErr != nil {
			return Config{}, genErr
		}
		cfg.AuthToken = tok
		return s.saveLocked(cfg)
	}

	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode agent config: %w", err)
	}
	if strings.TrimSpace(cfg.AuthToken) == "" {
		tok, genErr := generateToken()
		if genErr != nil {
			return Config{}, genErr
		}
		cfg.AuthToken = tok
		return s.saveLocked(cfg)
	}
	norm, err := normalizeConfig(cfg)
	if err != nil {
		return Config{}, err
	}
	return norm, nil
}

func (s *Store) saveLocked(cfg Config) (Config, error) {
	if strings.TrimSpace(cfg.AuthToken) == "" {
		tok, err := generateToken()
		if err != nil {
			return Config{}, err
		}
		cfg.AuthToken = tok
	}
	norm, err := normalizeConfig(cfg)
	if err != nil {
		return Config{}, err
	}

	encoded, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return Config{}, fmt.Errorf("encode agent config: %w", err)
	}
	encoded = append(encoded, '\n')

	target := filepath.Join(s.dataDir, configFileName)
	tmp, err := os.CreateTemp(s.dataDir, ".agent-*.json")
	if err != nil {
		return Config{}, fmt.Errorf("create temp agent config: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return Config{}, fmt.Errorf("write temp agent config: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return Config{}, fmt.Errorf("chmod agent config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return Config{}, fmt.Errorf("close temp agent config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return Config{}, fmt.Errorf("commit agent config: %w", err)
	}
	return norm, nil
}

func normalizeConfig(cfg Config) (Config, error) {
	if cfg.HTTPPort == 0 {
		cfg.HTTPPort = DefaultHTTPPort
	}
	if cfg.HTTPPort < 1024 || cfg.HTTPPort > 65535 {
		return Config{}, ErrInvalidHTTPPort
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	} else if cfg.MaxBodyBytes < minBodyBytes {
		cfg.MaxBodyBytes = minBodyBytes
	} else if cfg.MaxBodyBytes > maxBodyBytesLimit {
		cfg.MaxBodyBytes = maxBodyBytesLimit
	}
	cfg.AuthToken = strings.TrimSpace(cfg.AuthToken)
	return cfg, nil
}

func generateToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate agent token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
