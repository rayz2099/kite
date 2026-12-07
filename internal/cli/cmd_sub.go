package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/app"
)

func newSubCmd(rt *cliRuntime) *cobra.Command {
	sub := &cobra.Command{
		Use:     "sub",
		Aliases: []string{"subscription", "subscriptions"},
		Short:   "Manage proxy subscriptions and profiles",
	}

	sub.AddCommand(
		newSubListCmd(rt),
		newSubAddCmd(rt),
		newSubUpdateCmd(rt),
		newSubDeleteCmd(rt),
		newSubRefreshCmd(rt),
		newSubApplyCmd(rt),
		newSubProxyCmd(rt),
		newSubKiteRulesCmd(rt),
		newSubFilterCmd(rt),
	)
	return sub
}

func newSubListCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List configured subscriptions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			items, err := svc.ListSubscriptions(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(items)
			}
			rows := make([][]string, 0, len(items))
			for _, item := range items {
				rows = append(rows, []string{
					item.ID,
					item.Name,
					item.Format,
					strconv.Itoa(item.NodeCount),
					boolWord(item.Applied),
					boolWord(item.HasDraft),
					boolWord(item.UseKiteRules),
					boolWord(item.UseProxy),
					item.URL,
				})
			}
			return p.printTable([]string{"ID", "NAME", "FORMAT", "NODES", "APPLIED", "DRAFT", "KITE_RULES", "PROXY", "SOURCE"}, rows)
		},
	}
}

func newSubAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		name         string
		rawURL       string
		filePath     string
		format       string
		useProxy     bool
		kiteRules    bool
		excludeRegex string
	)
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a subscription from URL or local file",
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := pickSubSource(rawURL, filePath)
			if err != nil {
				return err
			}
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			ctx := defaultContext(cmd)
			item, err := svc.AddSubscription(ctx, name, source, format, useProxy, excludeRegex)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("kite-rules") {
				item, err = svc.SetSubscriptionKiteRules(ctx, item.ID, kiteRules)
				if err != nil {
					return err
				}
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Display name of the subscription")
	cmd.Flags().StringVar(&rawURL, "url", "", "Remote HTTP(S) subscription URL")
	cmd.Flags().StringVar(&filePath, "file", "", "Local subscription or sing-box JSON file path")
	cmd.Flags().StringVar(&format, "format", "auto", "Format (auto|clash|ss-url|ss-url-b64|sing-box)")
	cmd.Flags().BoolVar(&useProxy, "proxy", false, "Fetch via local Kite proxy")
	cmd.Flags().BoolVar(&kiteRules, "kite-rules", true, "Override Kite built-in rules/DNS toggle")
	cmd.Flags().StringVar(&excludeRegex, "exclude", "", "Regex to filter out node names")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newSubUpdateCmd(rt *cliRuntime) *cobra.Command {
	var (
		id           string
		name         string
		rawURL       string
		filePath     string
		format       string
		useProxy     bool
		excludeRegex string
	)
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Edit an existing subscription source",
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := pickSubSource(rawURL, filePath)
			if err != nil {
				return err
			}
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			item, err := svc.UpdateSubscription(defaultContext(cmd), id, name, source, format, useProxy, excludeRegex)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "Subscription ID")
	cmd.Flags().StringVar(&name, "name", "", "Updated subscription name")
	cmd.Flags().StringVar(&rawURL, "url", "", "Updated remote HTTP(S) URL")
	cmd.Flags().StringVar(&filePath, "file", "", "Updated local file path")
	cmd.Flags().StringVar(&format, "format", "auto", "Format (auto|clash|ss-url|ss-url-b64|sing-box)")
	cmd.Flags().BoolVar(&useProxy, "proxy", false, "Fetch via local Kite proxy")
	cmd.Flags().StringVar(&excludeRegex, "exclude", "", "Updated node filter regex")
	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newSubDeleteCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a subscription and its profiles",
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
			if err := svc.DeleteSubscription(defaultContext(cmd), args[0]); err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(map[string]string{"deleted": args[0]})
			}
			return p.printKV([][2]string{{"Deleted", args[0]}})
		},
	}
}

func newSubRefreshCmd(rt *cliRuntime) *cobra.Command {
	var (
		useProxy bool
	)
	cmd := &cobra.Command{
		Use:   "refresh <id>",
		Short: "Refresh a subscription draft without interrupting running Core",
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
			effectiveProxy := useProxy
			if !cmd.Flags().Changed("proxy") {
				items, listErr := svc.ListSubscriptions(ctx)
				if listErr == nil {
					for _, item := range items {
						if item.ID == args[0] {
							effectiveProxy = item.UseProxy
							break
						}
					}
				}
			}
			item, err := svc.RefreshSubscription(ctx, args[0], effectiveProxy)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
	cmd.Flags().BoolVar(&useProxy, "proxy", false, "Override whether to fetch via local proxy")
	return cmd
}

func newSubApplyCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "apply <id>",
		Short: "Validate and apply a subscription draft and reload/start Core",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCoreStatusAction(rt, cmd, func(svc *app.KiteService) (app.CoreStatus, error) {
				return svc.ApplySubscription(defaultContext(cmd), args[0])
			})
		},
	}
}

func newSubProxyCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "proxy <id> <on|off>",
		Short: "Enable or disable fetching subscription via local proxy",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			enabled, err := parseToggle(args[1])
			if err != nil {
				return err
			}
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			item, err := svc.SetSubscriptionProxy(defaultContext(cmd), args[0], enabled)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
}

func newSubKiteRulesCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "kite-rules <id> <on|off>",
		Short: "Enable or disable Kite built-in rules/DNS takeover for a subscription",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			enabled, err := parseToggle(args[1])
			if err != nil {
				return err
			}
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			item, err := svc.SetSubscriptionKiteRules(defaultContext(cmd), args[0], enabled)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
}

func newSubFilterCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "filter <id> <pattern>",
		Short: "Update custom node exclude regex for a subscription",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			item, err := svc.UpdateSubscriptionFilter(defaultContext(cmd), args[0], args[1])
			if err != nil {
				return err
			}
			rt.notifyGUI()
			return printSubscriptionResult(p, item)
		},
	}
}

func pickSubSource(rawURL, filePath string) (string, error) {
	if rawURL != "" && filePath != "" {
		return "", fmt.Errorf("specify either --url or --file, not both")
	}
	if rawURL != "" {
		return rawURL, nil
	}
	if filePath != "" {
		return filePath, nil
	}
	return "", fmt.Errorf("either --url or --file is required")
}

func printSubscriptionResult(p *printer, item app.SubscriptionItem) error {
	if p.isJSON() {
		return p.printJSON(item)
	}
	return p.printKV([][2]string{
		{"ID", item.ID},
		{"Name", item.Name},
		{"Format", item.Format},
		{"Nodes", strconv.Itoa(item.NodeCount)},
		{"Applied", boolWord(item.Applied)},
		{"Has Draft", boolWord(item.HasDraft)},
		{"Kite Rules", boolWord(item.UseKiteRules)},
		{"Use Proxy", boolWord(item.UseProxy)},
		{"Source", item.URL},
	})
}
