package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

func newPolicyCmd(rt *cliRuntime) *cobra.Command {
	policy := &cobra.Command{
		Use:     "policy",
		Aliases: []string{"policies", "group", "groups"},
		Short:   "Inspect, select, and latency-test policy groups and outbounds",
	}

	policy.AddCommand(
		newPolicyListCmd(rt),
		newPolicySelectCmd(rt),
		newPolicyTestCmd(rt),
	)
	return policy
}

func newPolicyListCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List policy groups, current selections, and measured latencies",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			groups, err := svc.PolicyGroups(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(groups)
			}
			rows := make([][]string, 0, len(groups))
			for _, g := range groups {
				delayStr := "-"
				if d, ok := g.Latencies[g.Now]; ok && d > 0 {
					delayStr = fmt.Sprintf("%d ms", d)
				}
				rows = append(rows, []string{
					g.Tag,
					g.Type,
					g.Now,
					delayStr,
					strings.Join(g.All, ", "),
				})
			}
			return p.printTable([]string{"GROUP", "TYPE", "CURRENT", "LATENCY", "ALL"}, rows)
		},
	}
}

func newPolicySelectCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "select <group> <outbound>",
		Short: "Select an outbound inside a selector policy group",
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
			if err := svc.SelectOutbound(defaultContext(cmd), args[0], args[1]); err != nil {
				return err
			}
			rt.notifyGUI()
			res := map[string]string{
				"group":    args[0],
				"outbound": args[1],
			}
			if p.isJSON() {
				return p.printJSON(res)
			}
			return p.printKV([][2]string{
				{"Group", args[0]},
				{"Selected", args[1]},
			})
		},
	}
}

func newPolicyTestCmd(rt *cliRuntime) *cobra.Command {
	var outbound bool
	cmd := &cobra.Command{
		Use:   "test <name>",
		Short: "Run URL latency test for a policy group or single outbound",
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

			if outbound {
				delay, err := svc.URLTestOutbound(ctx, args[0])
				if err != nil {
					return err
				}
				rt.notifyGUI()
				res := map[string]any{"outbound": args[0], "delayMs": delay}
				if p.isJSON() {
					return p.printJSON(res)
				}
				return p.printKV([][2]string{
					{"Outbound", args[0]},
					{"Delay", fmt.Sprintf("%d ms", delay)},
				})
			}

			delays, err := svc.URLTestGroup(ctx, args[0])
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(map[string]any{"group": args[0], "delays": delays})
			}
			names := make([]string, 0, len(delays))
			for k := range delays {
				names = append(names, k)
			}
			sort.Strings(names)
			rows := make([][]string, 0, len(names))
			for _, name := range names {
				d := delays[name]
				delayText := "timeout"
				if d > 0 {
					delayText = fmt.Sprintf("%d ms", d)
				}
				rows = append(rows, []string{name, delayText})
			}
			return p.printTable([]string{"OUTBOUND", "DELAY"}, rows)
		},
	}
	cmd.Flags().BoolVar(&outbound, "outbound", false, "Test a single outbound instead of a policy group")
	return cmd
}
