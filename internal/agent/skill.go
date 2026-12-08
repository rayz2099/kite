package agent

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed skill/SKILL.md
var embeddedSkillMD []byte

// ErrUnknownSkillTarget 表示指定的外部 Agent Skill 安装目标不在受支持列表中。
var ErrUnknownSkillTarget = errors.New("agent: unknown skill target")

// SkillTarget 描述单一外部 Agent（如 Claude Code、Codex、Antigravity、Cursor）的 Kite Skill 安装状态。
type SkillTarget struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Detected  bool   `json:"detected"`
	Installed bool   `json:"installed"`
	UpToDate  bool   `json:"upToDate"`
}

type skillTargetSpec struct {
	id       string
	name     string
	baseDirs []string
	relPath  string
}

var supportedSkillTargets = []skillTargetSpec{
	{
		id:       "claude",
		name:     "Claude Code",
		baseDirs: []string{".claude"},
		relPath:  filepath.Join(".claude", "skills", "kite", "SKILL.md"),
	},
	{
		id:       "codex",
		name:     "Codex CLI",
		baseDirs: []string{".codex"},
		relPath:  filepath.Join(".codex", "skills", "kite", "SKILL.md"),
	},
	{
		id:       "antigravity",
		name:     "Antigravity",
		baseDirs: []string{".gemini", filepath.Join(".gemini", "config")},
		relPath:  filepath.Join(".gemini", "config", "skills", "kite", "SKILL.md"),
	},
	{
		id:       "cursor",
		name:     "Cursor",
		baseDirs: []string{".cursor"},
		relPath:  filepath.Join(".cursor", "skills", "kite", "SKILL.md"),
	},
}

// EmbeddedSkillContent 返回内置的 Kite SKILL.md 原始 Markdown 内容副本。
func EmbeddedSkillContent() []byte {
	return slices.Clone(embeddedSkillMD)
}

// ListSkillTargets 扫描指定用户主目录下的各外部 Agent 目录并返回安装与同步状态。
func ListSkillTargets(homeDir string) []SkillTarget {
	home := resolveHomeDir(homeDir)
	out := make([]SkillTarget, 0, len(supportedSkillTargets))
	for _, spec := range supportedSkillTargets {
		out = append(out, inspectSkillTarget(home, spec))
	}
	return out
}

// InstallSkill 将内置 SKILL.md 原子写入指定外部 Agent 的技能目录并刷新该目标状态。
func InstallSkill(homeDir, targetID string) (SkillTarget, error) {
	home := resolveHomeDir(homeDir)
	spec, ok := findSkillSpec(targetID)
	if !ok {
		return SkillTarget{}, fmt.Errorf("%w: %s", ErrUnknownSkillTarget, targetID)
	}
	if home == "" {
		return SkillTarget{}, errors.New("agent: user home directory is empty")
	}

	dest := filepath.Join(home, spec.relPath)
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SkillTarget{}, fmt.Errorf("create skill dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".SKILL-*.md")
	if err != nil {
		return SkillTarget{}, fmt.Errorf("create temp skill file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(embeddedSkillMD); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return SkillTarget{}, fmt.Errorf("write skill file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return SkillTarget{}, fmt.Errorf("chmod skill file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return SkillTarget{}, fmt.Errorf("close skill file: %w", err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return SkillTarget{}, fmt.Errorf("install skill file: %w", err)
	}
	return inspectSkillTarget(home, spec), nil
}

// UninstallSkill 移除指定外部 Agent 目录下的 Kite SKILL.md（若所在 kite 目录为空则一并清理）。
func UninstallSkill(homeDir, targetID string) (SkillTarget, error) {
	home := resolveHomeDir(homeDir)
	spec, ok := findSkillSpec(targetID)
	if !ok {
		return SkillTarget{}, fmt.Errorf("%w: %s", ErrUnknownSkillTarget, targetID)
	}
	if home == "" {
		return SkillTarget{}, errors.New("agent: user home directory is empty")
	}

	dest := filepath.Join(home, spec.relPath)
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return SkillTarget{}, fmt.Errorf("remove skill file %s: %w", dest, err)
	}
	// 仅当 kite 子目录已空时清理空目录，保留用户可能放置的自定义附件。
	_ = os.Remove(filepath.Dir(dest))
	return inspectSkillTarget(home, spec), nil
}

func resolveHomeDir(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	home, _ := os.UserHomeDir()
	return home
}

func findSkillSpec(targetID string) (skillTargetSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(targetID))
	for _, spec := range supportedSkillTargets {
		if spec.id == key {
			return spec, true
		}
	}
	return skillTargetSpec{}, false
}

func inspectSkillTarget(home string, spec skillTargetSpec) SkillTarget {
	dest := spec.relPath
	if home != "" {
		dest = filepath.Join(home, spec.relPath)
	}
	detected := false
	if home != "" {
		for _, base := range spec.baseDirs {
			if info, err := os.Stat(filepath.Join(home, base)); err == nil && info.IsDir() {
				detected = true
				break
			}
		}
	}
	installed := false
	upToDate := false
	if home != "" {
		if existing, err := os.ReadFile(dest); err == nil {
			installed = true
			upToDate = bytes.Equal(existing, embeddedSkillMD)
		}
	}
	return SkillTarget{
		ID:        spec.id,
		Name:      spec.name,
		Path:      dest,
		Detected:  detected,
		Installed: installed,
		UpToDate:  upToDate,
	}
}
