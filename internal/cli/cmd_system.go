package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/app"
)

func newActivityCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "activity",
		Short: "Show live traffic rates, totals, and top connections",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			snap, err := svc.Activity(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(snap)
			}
			if err := p.printKV([][2]string{
				{"Running", boolWord(snap.Running)},
				{"Download Rate", formatRate(snap.DownloadRate)},
				{"Upload Rate", formatRate(snap.UploadRate)},
				{"Total Download", formatBytes(snap.TotalDownload)},
				{"Total Upload", formatBytes(snap.TotalUpload)},
				{"Direct Bytes", formatBytes(snap.DirectBytes)},
				{"Proxy Bytes", formatBytes(snap.ProxyBytes)},
				{"Active Connections", strconv.Itoa(snap.ActiveConnections)},
			}); err != nil {
				return err
			}
			rows := make([][]string, 0, len(snap.Connections))
			for _, c := range snap.Connections {
				rows = append(rows, []string{
					c.Network,
					c.Host,
					c.Process,
					c.Rule,
					c.Outbound,
					formatBytes(c.Download),
					formatBytes(c.Upload),
				})
			}
			return p.printTable([]string{"NET", "HOST", "PROCESS", "RULE", "OUTBOUND", "DOWN", "UP"}, rows)
		},
	}
}

func newLogsCmd(rt *cliRuntime) *cobra.Command {
	var (
		source string
		limit  int
	)
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Print recent GUI or helper logs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			lines, err := svc.RecentLogs(defaultContext(cmd), source, limit)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(map[string]any{
					"source": source,
					"lines":  lines,
				})
			}
			for _, line := range lines {
				_, _ = fmt.Fprintln(p.out, line)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&source, "source", "helper", "Log source (helper|gui)")
	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum trailing lines")
	return cmd
}

func newSettingsCmd(rt *cliRuntime) *cobra.Command {
	s := &cobra.Command{
		Use:     "settings",
		Aliases: []string{"config"},
		Short:   "Inspect and update Kite application settings",
	}
	s.AddCommand(newSettingsGetCmd(rt), newSettingsSetCmd(rt))
	return s
}

func newSettingsGetCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Show all application settings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.GetSettings(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return printSettingsText(p, st)
		},
	}
}

func newSettingsSetCmd(rt *cliRuntime) *cobra.Command {
	var (
		theme               string
		language            string
		autoStartProxy      bool
		showTraySpeed       bool
		tunEnabled          bool
		sysProxyEnabled     bool
		allowLAN            bool
		mixedPort           int
		mode                string
		logLevel            string
		autoCheckUpdate     bool
		updateIntervalHours int
		vpnCompat           bool
		preferIPv6          bool
	)
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Update application settings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}

			var req app.UpdateSettingsRequest
			changed := false
			f := cmd.Flags()
			if f.Changed("theme") {
				req.Theme = &theme
				changed = true
			}
			if f.Changed("language") {
				req.Language = &language
				changed = true
			}
			if f.Changed("auto-start") {
				req.AutoStartProxy = &autoStartProxy
				changed = true
			}
			if f.Changed("tray-speed") {
				req.ShowTraySpeed = &showTraySpeed
				changed = true
			}
			if f.Changed("tun") {
				req.TUNEnabled = &tunEnabled
				changed = true
			}
			if f.Changed("sysproxy") {
				req.SystemProxyEnabled = &sysProxyEnabled
				changed = true
			}
			if f.Changed("allow-lan") {
				req.AllowLAN = &allowLAN
				changed = true
			}
			if f.Changed("mixed-port") {
				req.MixedPort = &mixedPort
				changed = true
			}
			if f.Changed("mode") {
				req.Mode = &mode
				changed = true
			}
			if f.Changed("log-level") {
				req.LogLevel = &logLevel
				changed = true
			}
			if f.Changed("auto-check-update") {
				req.AutoCheckUpdate = &autoCheckUpdate
				changed = true
			}
			if f.Changed("update-interval") {
				req.UpdateIntervalHours = &updateIntervalHours
				changed = true
			}
			if f.Changed("vpn-compat") {
				req.VPNCompat = &vpnCompat
				changed = true
			}
			if f.Changed("prefer-ipv6") {
				req.PreferIPv6 = &preferIPv6
				changed = true
			}
			if !changed {
				return fmt.Errorf("specify at least one setting flag to update")
			}

			updated, err := svc.UpdateSettings(defaultContext(cmd), req)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(updated)
			}
			return printSettingsText(p, updated)
		},
	}
	f := cmd.Flags()
	f.StringVar(&theme, "theme", "", "Theme (system|light|dark)")
	f.StringVar(&language, "language", "", "Language (system|en|zh)")
	f.BoolVar(&autoStartProxy, "auto-start", false, "Auto-start Core when Kite launches")
	f.BoolVar(&showTraySpeed, "tray-speed", false, "Show live traffic speed in tray")
	f.BoolVar(&tunEnabled, "tun", false, "Enable TUN proxy")
	f.BoolVar(&sysProxyEnabled, "sysproxy", false, "Enable OS system proxy")
	f.BoolVar(&allowLAN, "allow-lan", false, "Allow LAN connections on mixed port")
	f.IntVar(&mixedPort, "mixed-port", 0, "Mixed HTTP/SOCKS5 listen port")
	f.StringVar(&mode, "mode", "", "Outbound routing mode (rule|global|direct)")
	f.StringVar(&logLevel, "log-level", "", "Log level (error|info|debug)")
	f.BoolVar(&autoCheckUpdate, "auto-check-update", true, "Automatically check for updates")
	f.IntVar(&updateIntervalHours, "update-interval", 6, "Update check interval in hours")
	f.BoolVar(&vpnCompat, "vpn-compat", true, "Bypass private/enterprise VPN subnets in TUN and allow VPN processes direct")
	f.BoolVar(&preferIPv6, "prefer-ipv6", false, "Prefer IPv6 resolution and routing (sets DNS strategy to prefer_ipv6)")
	return cmd
}

func newHelperCmd(rt *cliRuntime) *cobra.Command {
	h := &cobra.Command{
		Use:   "helper",
		Short: "Inspect, install, or uninstall the privileged kite-helper service",
	}
	h.AddCommand(
		&cobra.Command{
			Use:   "status",
			Short: "Show kite-helper installation and runtime status",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.GetState(defaultContext(cmd))
				if err != nil {
					return err
				}
				info := map[string]any{
					"installed":   st.Core.HelperInstalled,
					"running":     st.Core.HelperRunning,
					"version":     st.HelperVersion,
					"needsUpdate": st.HelperNeedsUpdate,
				}
				if p.isJSON() {
					return p.printJSON(info)
				}
				return p.printKV([][2]string{
					{"Installed", boolWord(st.Core.HelperInstalled)},
					{"Running", boolWord(st.Core.HelperRunning)},
					{"Version", st.HelperVersion},
					{"Needs Update", boolWord(st.HelperNeedsUpdate)},
				})
			},
		},
		&cobra.Command{
			Use:   "install",
			Short: "Install or upgrade the privileged kite-helper background service",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				if err := svc.InstallHelper(defaultContext(cmd)); err != nil {
					return err
				}
				rt.notifyGUI()
				if p.isJSON() {
					return p.printJSON(map[string]string{"status": "installed"})
				}
				return p.printKV([][2]string{{"Helper", "installed and running"}})
			},
		},
		&cobra.Command{
			Use:   "uninstall",
			Short: "Stop and remove the privileged kite-helper background service",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				if err := svc.UninstallHelper(defaultContext(cmd)); err != nil {
					return err
				}
				rt.notifyGUI()
				if p.isJSON() {
					return p.printJSON(map[string]string{"status": "uninstalled"})
				}
				return p.printKV([][2]string{{"Helper", "uninstalled"}})
			},
		},
	)
	return h
}

func newUpdateCmd(rt *cliRuntime) *cobra.Command {
	u := &cobra.Command{
		Use:   "update",
		Short: "Check for and install Kite releases",
	}

	var checkProxy bool
	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "Check GitHub Releases for newer versions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			info, err := svc.CheckUpdate(defaultContext(cmd), checkProxy)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(info)
			}
			return p.printKV([][2]string{
				{"Current", info.CurrentVersion},
				{"Latest", info.LatestVersion},
				{"Has Update", boolWord(info.HasUpdate)},
				{"Asset", info.AssetName},
				{"Release URL", info.ReleaseURL},
			})
		},
	}
	checkCmd.Flags().BoolVar(&checkProxy, "proxy", false, "Check via local proxy")

	var installProxy bool
	installCmd := &cobra.Command{
		Use:   "install",
		Short: "Download, verify SHA-256, and install the latest Kite release",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			if err := svc.InstallUpdate(defaultContext(cmd), installProxy); err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(map[string]string{"status": "updated"})
			}
			return p.printKV([][2]string{{"Update", "downloaded, verified, and applied"}})
		},
	}
	installCmd.Flags().BoolVar(&installProxy, "proxy", false, "Download via local proxy")

	u.AddCommand(checkCmd, installCmd)
	return u
}

func printSettingsText(p *printer, st app.Settings) error {
	return p.printKV([][2]string{
		{"Version", st.Version},
		{"Theme", st.Theme},
		{"Language", st.Language},
		{"Mode", st.Mode},
		{"TUN", boolWord(st.TUNEnabled)},
		{"System Proxy", boolWord(st.SystemProxyEnabled)},
		{"Allow LAN", boolWord(st.AllowLAN)},
		{"Mixed Port", strconv.Itoa(st.MixedPort)},
		{"VPN Compat", boolWord(st.VPNCompat)},
		{"Prefer IPv6", boolWord(st.PreferIPv6)},
		{"Auto Start Proxy", boolWord(st.AutoStartProxy)},
		{"Tray Speed", boolWord(st.ShowTraySpeed)},
		{"Log Level", strings.ToLower(st.LogLevel)},
		{"Auto Check Update", boolWord(st.AutoCheckUpdate)},
		{"Update Interval", fmt.Sprintf("%d h", st.UpdateIntervalHours)},
		{"Log Dir", st.LogDir},
		{"Helper Log", st.HelperLogPath},
	})
}
