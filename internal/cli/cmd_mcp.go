package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/agent"
)

func newMCPCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Run Kite MCP server over stdio (for Claude Code, Codex, Cursor, and Antigravity)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rt.service()
			if err != nil {
				return err
			}
			srv, err := svc.NewMCPServer()
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			in := cmd.InOrStdin()
			out := rt.opts.Stdout
			return srv.ServeStdio(ctx, in, out)
		},
	}
}

func newSkillCmd(rt *cliRuntime) *cobra.Command {
	s := &cobra.Command{
		Use:   "skill",
		Short: "Inspect and install the built-in Kite Agent SKILL.md (including Pinky phone capture workflow)",
	}
	s.AddCommand(
		newSkillStatusCmd(rt),
		newSkillShowCmd(rt),
		newSkillInstallCmd(rt),
		newSkillUninstallCmd(rt),
	)
	return s
}

func newSkillStatusCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show Kite Skill installation status across detected Agent clients",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.GetAgentStatus(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			rows := make([][]string, 0, len(st.SkillTargets))
			for _, t := range st.SkillTargets {
				rows = append(rows, []string{t.ID, t.Name, boolWord(t.Detected), boolWord(t.Installed), boolWord(t.UpToDate), t.Path})
			}
			return p.printTable([]string{"ID", "CLIENT", "DETECTED", "INSTALLED", "UP-TO-DATE", "PATH"}, rows)
		},
	}
}

func newSkillShowCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the embedded Kite Agent SKILL.md document",
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprint(rt.opts.Stdout, string(agent.EmbeddedSkillContent()))
			return err
		},
	}
}

func newSkillInstallCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "install <claude|codex|antigravity|cursor|all>",
		Short: "Install or update Kite SKILL.md for a target Agent client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			target := strings.ToLower(strings.TrimSpace(args[0]))
			if target == "all" {
				st, err := svc.GetAgentStatus(defaultContext(cmd))
				if err != nil {
					return err
				}
				var lastErr error
				for _, item := range st.SkillTargets {
					if !item.Detected && !item.Installed {
						continue
					}
					if _, installErr := svc.InstallAgentSkill(defaultContext(cmd), item.ID); installErr != nil {
						lastErr = installErr
					}
				}
				if lastErr != nil {
					return lastErr
				}
			} else {
				if _, err := svc.InstallAgentSkill(defaultContext(cmd), target); err != nil {
					return err
				}
			}
			st, err := svc.GetAgentStatus(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st.SkillTargets)
			}
			rows := make([][]string, 0, len(st.SkillTargets))
			for _, t := range st.SkillTargets {
				rows = append(rows, []string{t.ID, t.Name, boolWord(t.Installed), t.Path})
			}
			return p.printTable([]string{"ID", "CLIENT", "INSTALLED", "PATH"}, rows)
		},
	}
}

func newSkillUninstallCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall <claude|codex|antigravity|cursor>",
		Short: "Remove installed Kite SKILL.md from a target Agent client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.UninstallAgentSkill(defaultContext(cmd), args[0])
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st.SkillTargets)
			}
			return p.printKV([][2]string{{"Removed", args[0]}})
		},
	}
}
