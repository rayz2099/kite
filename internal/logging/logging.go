package logging

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// LevelError 表示仅记录错误日志的默认级别。
	LevelError = "error"
	// LevelInfo 表示常规运行日志级别。
	LevelInfo = "info"
	// LevelDebug 表示详细调试日志级别。
	LevelDebug = "debug"

	// FormatText 表示面向终端与人工排查的文本格式日志。
	FormatText = "text"
	// FormatJSON 表示结构化 JSON 日志格式。
	FormatJSON = "json"

	defaultRecentLines = 200
)

var (
	// ErrInvalidConfig 表示日志初始化缺少必需的文件路径或格式配置。
	ErrInvalidConfig = errors.New("logging: invalid config")
	// ErrInvalidLevel 表示日志级别不在 error/info/debug 允许范围内。
	ErrInvalidLevel = errors.New("logging: invalid log level")
	// ErrUnsupportedPlatform 表示当前操作系统不支持打开日志目录。
	ErrUnsupportedPlatform = errors.New("logging: unsupported platform")
)

// Config 定义文件与标准错误双写日志器的初始化参数。
type Config struct {
	FilePath string
	Level    string
	Format   string
	Stderr   io.Writer
}

// Logger 封装双写 slog.Logger、可热更新的 LevelVar 与底层日志文件句柄。
type Logger struct {
	slogLogger *slog.Logger
	levelVar   *slog.LevelVar
	file       *os.File
	filePath   string
}

// New 创建同时输出到 stderr 与目标日志文件的结构化日志器，并支持运行期动态调整日志级别。
func New(cfg Config) (*Logger, error) {
	filePath := strings.TrimSpace(cfg.FilePath)
	if filePath == "" {
		return nil, fmt.Errorf("init logger: empty file path: %w", ErrInvalidConfig)
	}

	level, err := parseLevel(cfg.Level)
	if err != nil {
		return nil, err
	}

	logDir := filepath.Dir(filePath)
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, fmt.Errorf("create log directory %s: %w", logDir, err)
	}

	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file %s: %w", filePath, err)
	}

	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	levelVar := &slog.LevelVar{}
	levelVar.Set(level)

	writer := io.MultiWriter(stderr, file)
	opts := &slog.HandlerOptions{Level: levelVar}

	var handler slog.Handler
	format := strings.ToLower(strings.TrimSpace(cfg.Format))
	switch format {
	case "", FormatText:
		handler = slog.NewTextHandler(writer, opts)
	case FormatJSON:
		handler = slog.NewJSONHandler(writer, opts)
	default:
		_ = file.Close()
		return nil, fmt.Errorf("unsupported log format %q: %w", cfg.Format, ErrInvalidConfig)
	}

	return &Logger{
		slogLogger: slog.New(handler),
		levelVar:   levelVar,
		file:       file,
		filePath:   filePath,
	}, nil
}

// Slog 返回底层标准库 *slog.Logger 供各领域组件注入使用。
func (l *Logger) Slog() *slog.Logger {
	return l.slogLogger
}

// LevelVar 返回可动态调整的日志级别控制器。
func (l *Logger) LevelVar() *slog.LevelVar {
	return l.levelVar
}

// FilePath 返回当前打开的日志文件路径。
func (l *Logger) FilePath() string {
	return l.filePath
}

// SetLevel 在运行期热更新日志级别，支持 error、info 与 debug。
func (l *Logger) SetLevel(level string) error {
	parsed, err := parseLevel(level)
	if err != nil {
		return err
	}
	l.levelVar.Set(parsed)
	return nil
}

// Close 刷新并关闭底层日志文件句柄。
func (l *Logger) Close() error {
	if l.file == nil {
		return nil
	}
	if err := l.file.Close(); err != nil {
		return fmt.Errorf("close log file: %w", err)
	}
	l.file = nil
	return nil
}

// DefaultGUILogPath 返回当前平台 GUI 进程的默认日志文件路径。
func DefaultGUILogPath() (string, error) {
	return defaultLogPath(runtime.GOOS, false)
}

// DefaultHelperLogPath 返回当前平台特权 Helper 进程的默认日志文件路径。
func DefaultHelperLogPath() (string, error) {
	return defaultLogPath(runtime.GOOS, true)
}

func defaultLogPath(goos string, isHelper bool) (string, error) {
	fileName := "kite.log"
	if isHelper {
		fileName = "kite-helper.log"
	}

	switch goos {
	case "darwin":
		if isHelper {
			return filepath.Join("/Library/Logs/Kite", fileName), nil
		}
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home dir: %w", err)
		}
		return filepath.Join(homeDir, "Library", "Logs", "Kite", fileName), nil
	case "windows":
		if isHelper {
			// LocalSystem 服务的 UserCacheDir 指向 systemprofile，统一落盘到 %ProgramData%\Kite\logs 以便普通用户 GUI 读取。
			programData := cmp.Or(strings.TrimSpace(os.Getenv("ProgramData")), `C:\ProgramData`)
			return filepath.Join(programData, "Kite", "logs", fileName), nil
		}
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("resolve local app data dir: %w", err)
		}
		return filepath.Join(cacheDir, "Kite", "logs", fileName), nil
	case "linux":
		if isHelper {
			// systemd 服务以 root 运行，统一落盘到 /var/log/kite 以便普通用户 GUI 只读排查。
			return filepath.Join("/var/log/kite", fileName), nil
		}
		if stateHome := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); stateHome != "" {
			return filepath.Join(stateHome, "kite", "logs", fileName), nil
		}
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home dir: %w", err)
		}
		return filepath.Join(homeDir, ".local", "state", "kite", "logs", fileName), nil
	default:
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("resolve user cache dir: %w", err)
		}
		return filepath.Join(cacheDir, "kite", "logs", fileName), nil
	}
}

// ReadRecent 读取指定日志文件末尾最多 maxLines 行；文件尚未创建时返回空切片而非报错。
func ReadRecent(path string, maxLines int) ([]string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("read recent logs: empty path: %w", ErrInvalidConfig)
	}
	if maxLines <= 0 {
		maxLines = defaultRecentLines
	}

	file, err := os.Open(trimmed)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, fmt.Errorf("open log file %s: %w", trimmed, err)
	}
	defer func() {
		_ = file.Close()
	}()

	// 使用定长环形缓冲按行流式读取，避免大日志文件占用过多内存或触发 Scanner 单行上限。
	ring := make([]string, maxLines)
	count := 0
	reader := bufio.NewReader(file)
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			cleaned := strings.TrimRight(line, "\r\n")
			ring[count%maxLines] = cleaned
			count++
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("read log file %s: %w", trimmed, readErr)
		}
	}

	if count == 0 {
		return []string{}, nil
	}
	if count <= maxLines {
		out := make([]string, count)
		copy(out, ring[:count])
		return out, nil
	}

	start := count % maxLines
	out := make([]string, 0, maxLines)
	out = append(out, ring[start:]...)
	out = append(out, ring[:start]...)
	return out, nil
}

// OpenDir 使用系统文件管理器打开指定日志目录，便于用户直接导出或排查日志文件。
func OpenDir(ctx context.Context, dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return fmt.Errorf("open log dir: empty dir: %w", ErrInvalidConfig)
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", trimmed)
	case "windows":
		cmd = exec.CommandContext(ctx, "explorer", trimmed)
		hideWindow(cmd)
	case "linux":
		cmd = exec.CommandContext(ctx, "xdg-open", trimmed)
	default:
		return fmt.Errorf("open log dir on %s: %w", runtime.GOOS, ErrUnsupportedPlatform)
	}

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("open log dir %s: %w", trimmed, err)
	}
	return nil
}

func parseLevel(raw string) (slog.Level, error) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	switch normalized {
	case "", LevelError:
		return slog.LevelError, nil
	case LevelInfo:
		return slog.LevelInfo, nil
	case LevelDebug:
		return slog.LevelDebug, nil
	default:
		return slog.LevelError, fmt.Errorf("parse log level %q: %w", raw, ErrInvalidLevel)
	}
}
