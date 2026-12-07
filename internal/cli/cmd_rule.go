package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/rule"
)

func newRuleCmd(rt *cliRuntime) *cobra.Command {
	r := &cobra.Command{
		Use:     "rule",
		Aliases: []string{"rules"},
		Short:   "Manage built-in routing presets, custom rules, and test route matching",
	}

	r.AddCommand(
		newRuleListCmd(rt),
		newRuleTestCmd(rt),
		newRulePresetCmd(rt),
		newRuleAddCmd(rt),
		newRuleDeleteCmd(rt),
		newRuleResetCmd(rt),
	)
	return r
}

func newRuleListCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show routing presets and custom rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			cfg, err := svc.GetRuleConfig(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(cfg)
			}
			if err := p.printKV([][2]string{
				{"CN Direct", boolWord(cfg.Presets.CNDirect)},
				{"Private Direct", boolWord(cfg.Presets.PrivateDirect)},
				{"Block QUIC", boolWord(cfg.Presets.BlockQUIC)},
				{"AI Proxy", boolWord(cfg.Presets.AIProxy)},
				{"Ad Block", boolWord(cfg.Presets.AdBlock)},
			}); err != nil {
				return err
			}
			rows := make([][]string, 0, len(cfg.CustomRules))
			for _, cr := range cfg.CustomRules {
				rows = append(rows, []string{cr.ID, boolWord(cr.Enabled), cr.MatchType, cr.Value, cr.Action})
			}
			return p.printTable([]string{"ID", "ENABLED", "TYPE", "VALUE", "ACTION"}, rows)
		},
	}
}

func newRuleTestCmd(rt *cliRuntime) *cobra.Command {
	var (
		port    uint16
		network string
	)
	cmd := &cobra.Command{
		Use:   "test <host>",
		Short: "Test which rule and outbound matches a target host or IP",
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
			res, err := svc.MatchRoute(defaultContext(cmd), args[0], port, network)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(res)
			}
			rows := [][2]string{
				{"Target", res.Target},
				{"Host", res.Host},
				{"Port", strconv.FormatUint(uint64(res.Port), 10)},
				{"Network", res.Network},
				{"Mode", res.Mode},
				{"Matched Rule", res.MatchedRule},
				{"Action", res.Action},
				{"Outbound", res.Outbound},
				{"Chain", strings.Join(res.Chain, " -> ")},
				{"Resolved IPs", strings.Join(res.ResolvedIPs, ", ")},
				{"Elapsed", fmt.Sprintf("%d ms", res.ElapsedMs)},
			}
			if res.DNSError != "" {
				rows = append(rows, [2]string{"DNS Error", res.DNSError})
			}
			return p.printKV(rows)
		},
	}
	cmd.Flags().Uint16Var(&port, "port", 443, "Destination port")
	cmd.Flags().StringVar(&network, "network", "tcp", "Transport protocol (tcp|udp)")
	return cmd
}

func newRulePresetCmd(rt *cliRuntime) *cobra.Command {
	var (
		cnDirect      bool
		privateDirect bool
		blockQUIC     bool
		aiProxy       bool
		adBlock       bool
	)
	cmd := &cobra.Command{
		Use:   "preset",
		Short: "Toggle built-in routing presets",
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
			cfg, err := svc.GetRuleConfig(ctx)
			if err != nil {
				return err
			}

			changed := false
			f := cmd.Flags()
			if f.Changed("cn-direct") {
				cfg.Presets.CNDirect = cnDirect
				changed = true
			}
			if f.Changed("private-direct") {
				cfg.Presets.PrivateDirect = privateDirect
				changed = true
			}
			if f.Changed("block-quic") {
				cfg.Presets.BlockQUIC = blockQUIC
				changed = true
			}
			if f.Changed("ai-proxy") {
				cfg.Presets.AIProxy = aiProxy
				changed = true
			}
			if f.Changed("ad-block") {
				cfg.Presets.AdBlock = adBlock
				changed = true
			}
			if !changed {
				return fmt.Errorf("specify at least one preset flag (e.g. --cn-direct=false)")
			}

			saved, err := svc.UpdateRuleConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{
				{"CN Direct", boolWord(saved.Presets.CNDirect)},
				{"Private Direct", boolWord(saved.Presets.PrivateDirect)},
				{"Block QUIC", boolWord(saved.Presets.BlockQUIC)},
				{"AI Proxy", boolWord(saved.Presets.AIProxy)},
				{"Ad Block", boolWord(saved.Presets.AdBlock)},
			})
		},
	}
	cmd.Flags().BoolVar(&cnDirect, "cn-direct", true, "Route CN domains & IPs directly")
	cmd.Flags().BoolVar(&privateDirect, "private-direct", true, "Route private/LAN/Tailscale directly")
	cmd.Flags().BoolVar(&blockQUIC, "block-quic", true, "Reject UDP/443 QUIC to stabilize proxy TCP fallback")
	cmd.Flags().BoolVar(&aiProxy, "ai-proxy", true, "Force AI & developer domains via proxy")
	cmd.Flags().BoolVar(&adBlock, "ad-block", false, "Enable built-in AdBlock rule-set")
	return cmd
}

func newRuleAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		ruleID    string
		matchType string
		value     string
		action    string
		disabled  bool
	)
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a custom routing rule",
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
			cfg, err := svc.GetRuleConfig(ctx)
			if err != nil {
				return err
			}

			id := strings.TrimSpace(ruleID)
			if id == "" {
				id = fmt.Sprintf("cli-%d", time.Now().UnixNano())
			}
			cfg.CustomRules = append(cfg.CustomRules, rule.CustomRule{
				ID:        id,
				Enabled:   !disabled,
				MatchType: matchType,
				Value:     value,
				Action:    action,
			})

			saved, err := svc.UpdateRuleConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{
				{"Added ID", id},
				{"Match", matchType + ":" + value},
				{"Action", action},
				{"Enabled", boolWord(!disabled)},
			})
		},
	}
	cmd.Flags().StringVar(&ruleID, "id", "", "Custom rule ID (auto-generated if omitted)")
	cmd.Flags().StringVar(&matchType, "type", "", "Match type (domain|domain_suffix|domain_keyword|ip_cidr|process_name)")
	cmd.Flags().StringVar(&value, "value", "", "Match target value")
	cmd.Flags().StringVar(&action, "action", "", "Rule action (proxy|direct|reject)")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Add rule in disabled state")
	_ = cmd.MarkFlagRequired("type")
	_ = cmd.MarkFlagRequired("value")
	_ = cmd.MarkFlagRequired("action")
	return cmd
}

func newRuleDeleteCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a custom routing rule by ID",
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
			ctx := defaultContext(cmd)
			cfg, err := svc.GetRuleConfig(ctx)
			if err != nil {
				return err
			}

			filtered := make([]rule.CustomRule, 0, len(cfg.CustomRules))
			found := false
			for _, cr := range cfg.CustomRules {
				if cr.ID == args[0] {
					found = true
					continue
				}
				filtered = append(filtered, cr)
			}
			if !found {
				return fmt.Errorf("custom rule %q not found", args[0])
			}
			cfg.CustomRules = filtered

			saved, err := svc.UpdateRuleConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{{"Deleted Rule", args[0]}})
		},
	}
}

func newRuleResetCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "reset",
		Short: "Reset routing rules to Kite defaults",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			saved, err := svc.ResetRuleConfig(defaultContext(cmd))
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{{"Status", "reset to defaults"}})
		},
	}
}
