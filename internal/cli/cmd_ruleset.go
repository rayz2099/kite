package cli

import (
	"cmp"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/internal/ruleset"
)

func newRuleSetCmd(rt *cliRuntime) *cobra.Command {
	rs := &cobra.Command{
		Use:     "ruleset",
		Aliases: []string{"rulesets"},
		Short:   "Manage built-in and custom rule-sets",
	}

	rs.AddCommand(
		newRuleSetListCmd(rt),
		newRuleSetSyncCmd(rt),
		newRuleSetConfigCmd(rt),
		newRuleSetAddCmd(rt),
		newRuleSetDeleteCmd(rt),
	)
	return rs
}

func newRuleSetListCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show rule-set sync configuration and cache status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			state, err := svc.GetRuleSetState(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(state)
			}
			return printRuleSetStateText(p, state)
		},
	}
}

func newRuleSetSyncCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Download/update all built-in and custom rule-sets",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			summary, err := svc.SyncRuleSets(defaultContext(cmd))
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(summary)
			}
			return p.printKV([][2]string{
				{"Total", strconv.Itoa(len(summary.Result.Items))},
				{"Succeeded", strconv.Itoa(summary.Result.Succeeded)},
				{"Failed", strconv.Itoa(summary.Result.Failed)},
			})
		},
	}
}

func newRuleSetConfigCmd(rt *cliRuntime) *cobra.Command {
	var (
		autoUpdate    bool
		intervalHours int
		useProxy      bool
		upstream      string
	)
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Update rule-set sync configuration",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			ctx := defaultContext(cmd)
			state, err := svc.GetRuleSetState(ctx)
			if err != nil {
				return err
			}

			cfg := state.Config
			changed := false
			f := cmd.Flags()
			if f.Changed("auto-update") {
				cfg.AutoSync = autoUpdate
				changed = true
			}
			if f.Changed("interval-hours") {
				cfg.SyncIntervalHours = intervalHours
				changed = true
			}
			if f.Changed("use-proxy") {
				cfg.UseProxy = useProxy
				changed = true
			}
			if f.Changed("upstream") {
				cfg.UpstreamBaseURL = upstream
				changed = true
			}
			if !changed {
				return fmt.Errorf("specify at least one rule-set config flag")
			}

			updated, err := svc.UpdateRuleSetConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(updated)
			}
			return printRuleSetStateText(p, updated)
		},
	}
	cmd.Flags().BoolVar(&autoUpdate, "auto-update", true, "Enable background rule-set sync")
	cmd.Flags().IntVar(&intervalHours, "interval-hours", 24, "Sync interval in hours (6|12|24|168)")
	cmd.Flags().BoolVar(&useProxy, "use-proxy", false, "Use proxy for syncing & Core download_detour")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Upstream rule-set mirror base URL")
	return cmd
}

func newRuleSetAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		tag      string
		name     string
		rawURL   string
		filePath string
		format   string
		action   string
		disabled bool
	)
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a custom rule-set",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sourceKind, source, err := resolveRuleSetSource(rawURL, filePath)
			if err != nil {
				return err
			}
			detectedFormat := strings.TrimSpace(format)
			if detectedFormat == "" {
				if strings.HasSuffix(strings.ToLower(source), ".json") {
					detectedFormat = ruleset.FormatSource
				} else {
					detectedFormat = ruleset.FormatBinary
				}
			}

			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			cs := ruleset.CustomRuleSet{
				Tag:        tag,
				Name:       cmp.Or(strings.TrimSpace(name), tag),
				SourceKind: sourceKind,
				Source:     source,
				Format:     detectedFormat,
				Action:     action,
				Enabled:    !disabled,
			}
			state, err := svc.AddCustomRuleSet(defaultContext(cmd), cs)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(state)
			}
			return printRuleSetStateText(p, state)
		},
	}
	cmd.Flags().StringVar(&tag, "tag", "", "Unique rule-set tag")
	cmd.Flags().StringVar(&name, "name", "", "Display name (defaults to --tag)")
	cmd.Flags().StringVar(&rawURL, "url", "", "Remote HTTP(S) .srs or .json URL")
	cmd.Flags().StringVar(&filePath, "file", "", "Local .srs or .json file path")
	cmd.Flags().StringVar(&format, "format", "", "Rule-set format (binary|source; auto-detected by extension)")
	cmd.Flags().StringVar(&action, "action", ruleset.ActionDirect, "Action when matched (proxy|direct|reject)")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Add rule-set disabled")
	_ = cmd.MarkFlagRequired("tag")
	return cmd
}

func newRuleSetDeleteCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <tag>",
		Short: "Delete a custom rule-set by tag",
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
			state, err := svc.DeleteCustomRuleSet(defaultContext(cmd), args[0])
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(state)
			}
			return printRuleSetStateText(p, state)
		},
	}
}

func resolveRuleSetSource(rawURL, filePath string) (string, string, error) {
	if rawURL != "" && filePath != "" {
		return "", "", fmt.Errorf("specify either --url or --file, not both")
	}
	if rawURL != "" {
		return ruleset.SourceKindURL, rawURL, nil
	}
	if filePath != "" {
		abs, err := filepath.Abs(filePath)
		if err != nil {
			return "", "", fmt.Errorf("resolve local ruleset path: %w", err)
		}
		return ruleset.SourceKindFile, abs, nil
	}
	return "", "", fmt.Errorf("either --url or --file is required")
}

func printRuleSetStateText(p *printer, state app.RuleSetState) error {
	if err := p.printKV([][2]string{
		{"Auto Sync", boolWord(state.Config.AutoSync)},
		{"Interval", fmt.Sprintf("%d h", state.Config.SyncIntervalHours)},
		{"Use Proxy", boolWord(state.Config.UseProxy)},
		{"Upstream", state.Config.UpstreamBaseURL},
	}); err != nil {
		return err
	}
	rows := make([][]string, 0, len(state.Items))
	for _, item := range state.Items {
		rows = append(rows, []string{
			item.Tag,
			item.Name,
			boolWord(item.Builtin),
			item.Format,
			item.Action,
			boolWord(item.Enabled),
			boolWord(item.Cached),
			formatBytes(item.SizeBytes),
		})
	}
	return p.printTable([]string{"TAG", "NAME", "BUILTIN", "FORMAT", "ACTION", "ENABLED", "CACHED", "SIZE"}, rows)
}
