package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/dns"
)

func newDNSCmd(rt *cliRuntime) *cobra.Command {
	d := &cobra.Command{
		Use:   "dns",
		Short: "Manage split DNS servers, query strategy, and static hosts",
	}

	d.AddCommand(
		newDNSGetCmd(rt),
		newDNSSetCmd(rt),
		newDNSHostAddCmd(rt),
		newDNSHostDeleteCmd(rt),
		newDNSResetCmd(rt),
	)
	return d
}

func newDNSGetCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Show current DNS configuration and static hosts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			cfg, err := svc.GetDNSConfig(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(cfg)
			}
			if err := p.printKV([][2]string{
				{"Direct Server", cfg.DirectServer},
				{"Remote Server", cfg.RemoteServer},
				{"Strategy", cfg.Strategy},
			}); err != nil {
				return err
			}
			rows := make([][]string, 0, len(cfg.Hosts))
			for _, h := range cfg.Hosts {
				rows = append(rows, []string{h.Domain, h.IP})
			}
			return p.printTable([]string{"HOST DOMAIN", "IP"}, rows)
		},
	}
}

func newDNSSetCmd(rt *cliRuntime) *cobra.Command {
	var (
		direct   string
		remote   string
		strategy string
	)
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Update direct/remote DNS servers or query strategy",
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
			cfg, err := svc.GetDNSConfig(ctx)
			if err != nil {
				return err
			}

			changed := false
			f := cmd.Flags()
			if f.Changed("direct") {
				cfg.DirectServer = direct
				changed = true
			}
			if f.Changed("remote") {
				cfg.RemoteServer = remote
				changed = true
			}
			if f.Changed("strategy") {
				cfg.Strategy = strategy
				changed = true
			}
			if !changed {
				return fmt.Errorf("specify at least one of --direct, --remote, or --strategy")
			}

			saved, err := svc.UpdateDNSConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{
				{"Direct Server", saved.DirectServer},
				{"Remote Server", saved.RemoteServer},
				{"Strategy", saved.Strategy},
			})
		},
	}
	cmd.Flags().StringVar(&direct, "direct", "", "Direct DNS server (UDP IP or https://...)")
	cmd.Flags().StringVar(&remote, "remote", "", "Remote DNS server (UDP IP or https://...)")
	cmd.Flags().StringVar(&strategy, "strategy", "", "Query strategy (prefer_ipv4|ipv4_only|prefer_ipv6)")
	return cmd
}

func newDNSHostAddCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "host-add <domain> <ip...>",
		Short: "Add static DNS host mappings",
		Args:  cobra.MinimumNArgs(2),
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
			cfg, err := svc.GetDNSConfig(ctx)
			if err != nil {
				return err
			}

			domain := args[0]
			for _, ip := range args[1:] {
				cfg.Hosts = append(cfg.Hosts, dns.HostEntry{
					Domain: domain,
					IP:     ip,
				})
			}

			saved, err := svc.UpdateDNSConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{
				{"Domain", domain},
				{"IPs", strings.Join(args[1:], ", ")},
			})
		},
	}
}

func newDNSHostDeleteCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "host-delete <domain>",
		Short: "Remove all static host mappings for a domain",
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
			cfg, err := svc.GetDNSConfig(ctx)
			if err != nil {
				return err
			}

			target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(args[0])), ".")
			filtered := make([]dns.HostEntry, 0, len(cfg.Hosts))
			removed := 0
			for _, entry := range cfg.Hosts {
				norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry.Domain)), ".")
				if norm == target {
					removed++
					continue
				}
				filtered = append(filtered, entry)
			}
			if removed == 0 {
				return fmt.Errorf("host domain %q not found", args[0])
			}
			cfg.Hosts = filtered

			saved, err := svc.UpdateDNSConfig(ctx, cfg)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(saved)
			}
			return p.printKV([][2]string{{"Deleted Host", args[0]}})
		},
	}
}

func newDNSResetCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "reset",
		Short: "Reset DNS configuration to Kite defaults",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			saved, err := svc.ResetDNSConfig(defaultContext(cmd))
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
