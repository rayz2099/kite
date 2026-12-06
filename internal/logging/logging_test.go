package logging

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerTeeAndSetLevel(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "logs", "kite.log")
	var stderrBuf bytes.Buffer

	cfg := Config{
		FilePath: logPath,
		Format:   FormatJSON,
		Stderr:   &stderrBuf,
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	t.Cleanup(func() {
		_ = logger.Close()
	})

	logger.Slog().Info("hidden info message")
	logger.Slog().Error("visible error message")

	if err := logger.SetLevel(LevelInfo); err != nil {
		t.Fatalf("SetLevel(info) unexpected error: %v", err)
	}
	logger.Slog().Debug("hidden debug message")
	logger.Slog().Info("visible info message")

	if err := logger.SetLevel(LevelDebug); err != nil {
		t.Fatalf("SetLevel(debug) unexpected error: %v", err)
	}
	logger.Slog().Debug("visible debug message")

	if err := logger.SetLevel("trace"); !errors.Is(err, ErrInvalidLevel) {
		t.Fatalf("SetLevel(trace) error = %v, want %v", err, ErrInvalidLevel)
	}

	if err := logger.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}

	fileBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile() unexpected error: %v", err)
	}

	for name, content := range map[string]string{
		"stderr": stderrBuf.String(),
		"file":   string(fileBytes),
	} {
		if strings.Contains(content, "hidden info message") {
			t.Fatalf("%s unexpectedly contained error-filtered info message: %s", name, content)
		}
		if !strings.Contains(content, "visible error message") {
			t.Fatalf("%s missing default error message: %s", name, content)
		}
		if strings.Contains(content, "hidden debug message") {
			t.Fatalf("%s unexpectedly contained info-filtered debug message: %s", name, content)
		}
		if !strings.Contains(content, "visible info message") {
			t.Fatalf("%s missing info message: %s", name, content)
		}
		if !strings.Contains(content, "visible debug message") {
			t.Fatalf("%s missing post-switch debug message: %s", name, content)
		}
	}
}

func TestReadRecent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.log")

	empty, err := ReadRecent(missingPath, 50)
	if err != nil {
		t.Fatalf("ReadRecent(missing) unexpected error: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("ReadRecent(missing) len = %d, want 0", len(empty))
	}

	logPath := filepath.Join(dir, "kite.log")
	var b strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "line-%d\n", i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("WriteFile() unexpected error: %v", err)
	}

	tests := []struct {
		name     string
		maxLines int
		want     []string
	}{
		{name: "last 3 lines", maxLines: 3, want: []string{"line-8", "line-9", "line-10"}},
		{name: "all lines when limit larger", maxLines: 20, want: []string{"line-1", "line-2", "line-3", "line-4", "line-5", "line-6", "line-7", "line-8", "line-9", "line-10"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := ReadRecent(logPath, tc.maxLines)
			if err != nil {
				t.Fatalf("ReadRecent() unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ReadRecent() len = %d, want %d (%v)", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("ReadRecent()[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestDefaultLogPaths(t *testing.T) {
	t.Parallel()

	darwinHelper, err := defaultLogPath("darwin", true)
	if err != nil {
		t.Fatalf("defaultLogPath(darwin, helper) unexpected error: %v", err)
	}
	if darwinHelper != "/Library/Logs/Kite/kite-helper.log" {
		t.Fatalf("darwin helper path = %q, want /Library/Logs/Kite/kite-helper.log", darwinHelper)
	}

	darwinGUI, err := defaultLogPath("darwin", false)
	if err != nil {
		t.Fatalf("defaultLogPath(darwin, gui) unexpected error: %v", err)
	}
	if !strings.HasSuffix(darwinGUI, filepath.Join("Library", "Logs", "Kite", "kite.log")) {
		t.Fatalf("darwin gui path = %q, expected Library/Logs/Kite/kite.log suffix", darwinGUI)
	}

	winHelper, err := defaultLogPath("windows", true)
	if err != nil {
		t.Fatalf("defaultLogPath(windows, helper) unexpected error: %v", err)
	}
	if !strings.HasSuffix(winHelper, filepath.Join("Kite", "logs", "kite-helper.log")) {
		t.Fatalf("windows helper path = %q, expected Kite/logs/kite-helper.log suffix", winHelper)
	}

	linuxHelper, err := defaultLogPath("linux", true)
	if err != nil {
		t.Fatalf("defaultLogPath(linux, helper) unexpected error: %v", err)
	}
	if linuxHelper != "/var/log/kite/kite-helper.log" {
		t.Fatalf("linux helper path = %q, want /var/log/kite/kite-helper.log", linuxHelper)
	}

	linuxGUI, err := defaultLogPath("linux", false)
	if err != nil {
		t.Fatalf("defaultLogPath(linux, gui) unexpected error: %v", err)
	}
	if !strings.HasSuffix(linuxGUI, filepath.Join("kite", "logs", "kite.log")) {
		t.Fatalf("linux gui path = %q, expected kite/logs/kite.log suffix", linuxGUI)
	}
}
