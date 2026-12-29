package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/mitm"
)

func newMITMCmd(rt *cliRuntime) *cobra.Command {
	m := &cobra.Command{
		Use:   "mitm",
		Short: "Control HTTPS/HTTP MITM capture, Root CA trust, scopes, and exports",
	}

	m.AddCommand(
		newMITMStatusCmd(rt),
		newMITMOnCmd(rt),
		newMITMOffCmd(rt),
		newMITMPauseCmd(rt),
		newMITMResumeCmd(rt),
		newMITMCACmd(rt),
		newMITMAndroidCmd(rt),
		newMITMScopeCmd(rt),
		newMITMGroupCmd(rt),
		newMITMRewriteCmd(rt),
		newMITMSkipMediaCmd(rt),
		newMITMCapturesCmd(rt),
		newMITMShowCmd(rt),
		newMITMCURLCmd(rt),
		newMITMHARCmd(rt),
		newMITMClearCmd(rt),
	)
	return m
}

func newMITMStatusCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show MITM status, Root CA trust state, and active scopes",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.GetMITMStatus(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{
				{"MITM Enabled", boolWord(st.Enabled)},
				{"Capture Paused", boolWord(st.Paused)},
				{"Core Running", boolWord(st.CoreRunning)},
				{"CA Trusted", boolWord(st.CATrusted)},
				{"CA Cert Path", st.CACertPath},
				{"CA Fingerprint", st.CAFingerprint},
				{"Scopes", strconv.Itoa(len(st.Scopes))},
				{"Captured Entries", strconv.Itoa(st.CaptureCount)},
			})
		},
	}
}

func newMITMOnCmd(rt *cliRuntime) *cobra.Command {
	return newMITMToggleCmd(rt, "on", "Enable HTTPS/HTTP MITM capture", true)
}

func newMITMOffCmd(rt *cliRuntime) *cobra.Command {
	return newMITMToggleCmd(rt, "off", "Disable HTTPS/HTTP MITM capture", false)
}

func newMITMToggleCmd(rt *cliRuntime, use, short string, enabled bool) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.SetMITMEnabled(defaultContext(cmd), enabled)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{
				{"MITM Enabled", boolWord(st.Enabled)},
				{"Core Running", boolWord(st.CoreRunning)},
			})
		},
	}
}

func newMITMPauseCmd(rt *cliRuntime) *cobra.Command {
	return newMITMPauseToggleCmd(rt, "pause", "Pause writing new MITM capture entries", true)
}

func newMITMResumeCmd(rt *cliRuntime) *cobra.Command {
	return newMITMPauseToggleCmd(rt, "resume", "Resume writing new MITM capture entries", false)
}

func newMITMPauseToggleCmd(rt *cliRuntime, use, short string, paused bool) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			st, err := svc.SetMITMPaused(defaultContext(cmd), paused)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Capture Paused", boolWord(st.Paused)}})
		},
	}
}

func newMITMCACmd(rt *cliRuntime) *cobra.Command {
	ca := &cobra.Command{
		Use:   "ca",
		Short: "Inspect, trust, export, or serve the MITM Root CA certificate",
	}
	ca.AddCommand(
		&cobra.Command{
			Use:   "info",
			Short: "Show Root CA path, SHA-256 fingerprint, and trust status",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.GetMITMStatus(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st)
				}
				return p.printKV([][2]string{
					{"CA Cert Path", st.CACertPath},
					{"CA Fingerprint", st.CAFingerprint},
					{"CA Trusted", boolWord(st.CATrusted)},
				})
			},
		},
		&cobra.Command{
			Use:   "trust",
			Short: "Install the Root CA into the current OS trust store",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.InstallMITMCA(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st)
				}
				return p.printKV([][2]string{
					{"CA Cert Path", st.CACertPath},
					{"CA Trusted", boolWord(st.CATrusted)},
				})
			},
		},
		newMITMCAExportCmd(rt),
		&cobra.Command{
			Use:   "serve",
			Short: "Serve the Root CA and iOS .mobileconfig over LAN until Ctrl+C",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				ctx, stop := signal.NotifyContext(defaultContext(cmd), os.Interrupt, syscall.SIGTERM)
				defer stop()

				info, err := svc.StartMITMOnboarding(ctx)
				if err != nil {
					return err
				}
				if p.isJSON() {
					if err := p.printJSON(info); err != nil {
						return err
					}
				} else {
					if err := p.printKV([][2]string{
						{"Onboarding URL", info.URL},
						{"Cert URL", info.CertURL},
						{"MobileConfig URL", info.MobileConfigURL},
						{"Proxy", fmt.Sprintf("%s:%d", info.ProxyHost, info.ProxyPort)},
						{"CA Fingerprint", info.Fingerprint},
					}); err != nil {
						return err
					}
				}
				<-ctx.Done()
				return svc.StopMITMOnboarding(defaultContext(cmd))
			},
		},
	)
	return ca
}

func newMITMCAExportCmd(rt *cliRuntime) *cobra.Command {
	var (
		format  string
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export Root CA or Android onboarding artifacts (pem|der|android-sys|android-nsc|magisk-zip)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rt.service()
			if err != nil {
				return err
			}
			res, err := svc.ExportMITMCACert(defaultContext(cmd), format)
			if err != nil {
				return err
			}
			if trimmed := strings.TrimSpace(outPath); trimmed != "" {
				if err := os.WriteFile(trimmed, res.Data, 0o644); err != nil {
					return fmt.Errorf("write %s: %w", trimmed, err)
				}
				p, err := rt.printer()
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(map[string]any{
						"format":   res.Format,
						"filename": res.Filename,
						"path":     trimmed,
						"bytes":    len(res.Data),
					})
				}
				return p.printKV([][2]string{
					{"Format", res.Format},
					{"Suggested Name", res.Filename},
					{"Output Path", trimmed},
					{"Bytes", strconv.Itoa(len(res.Data))},
				})
			}
			_, err = cmd.OutOrStdout().Write(res.Data)
			return err
		},
	}
	cmd.Flags().StringVar(&format, "format", "pem", "Export format: pem, der, android-sys, android-nsc, or magisk-zip")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "Write output to file path instead of stdout")
	return cmd
}

func newMITMAndroidCmd(rt *cliRuntime) *cobra.Command {
	ac := &cobra.Command{
		Use:   "android",
		Short: "Configure ADB-connected Android devices for Kite MITM capture",
	}
	ac.AddCommand(
		&cobra.Command{
			Use:   "status",
			Short: "List connected ADB Android devices and inspect proxy/CA capabilities",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				devices, err := svc.ListAndroidMITMDevices(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(devices)
				}
				rows := make([][]string, 0, len(devices))
				for _, d := range devices {
					rows = append(rows, []string{
						d.Serial,
						d.State,
						d.Model,
						strconv.Itoa(d.SDKInt),
						boolWord(d.IsEmulator),
						d.RootMode,
						boolWord(d.SystemCAInstalled),
						d.Proxy,
					})
				}
				return p.printTable([]string{"SERIAL", "STATE", "MODEL", "SDK", "EMU", "ROOT", "SYS CA", "PROXY"}, rows)
			},
		},
		newMITMAndroidSetupCmd(rt),
		newMITMAndroidCleanupCmd(rt),
		newMITMAndroidPatchAPKCmd(rt),
	)
	return ac
}

func newMITMAndroidSetupCmd(rt *cliRuntime) *cobra.Command {
	var (
		serial     string
		mode       string
		noInjectCA bool
	)
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Configure USB reverse or LAN proxy and inject system CA when root/emulator is available",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			res, err := svc.SetupAndroidMITM(defaultContext(cmd), mitm.AndroidSetupOptions{
				Serial:         serial,
				Mode:           mode,
				InjectSystemCA: !noInjectCA,
			})
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(res)
			}
			pairs := [][2]string{
				{"Device", res.Device.Serial},
				{"Model", res.Device.Model},
				{"SDK", strconv.Itoa(res.Device.SDKInt)},
				{"Mode", res.Mode},
				{"Proxy", res.ProxyAddress},
				{"Reverse Active", boolWord(res.ReverseActive)},
				{"System CA Injected", boolWord(res.SystemCAInjected)},
				{"System CA Method", res.SystemCAMethod},
			}
			if err := p.printKV(pairs); err != nil {
				return err
			}
			for _, note := range res.Notes {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Note: %s\n", note); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serial, "serial", "", "Target ADB device serial (required when multiple devices are connected)")
	cmd.Flags().StringVar(&mode, "mode", "usb", "Proxy mode: usb (adb reverse) or lan")
	cmd.Flags().BoolVar(&noInjectCA, "no-inject-ca", false, "Only configure HTTP proxy without attempting system CA injection")
	return cmd
}

func newMITMAndroidCleanupCmd(rt *cliRuntime) *cobra.Command {
	var serial string
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Clear global HTTP proxy and remove Kite adb reverse port mapping",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			if err := svc.CleanupAndroidMITM(defaultContext(cmd), serial); err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(map[string]any{"cleaned": true, "serial": serial})
			}
			return p.printKV([][2]string{{"Cleaned", "yes"}, {"Serial", serial}})
		},
	}
	cmd.Flags().StringVar(&serial, "serial", "", "Target ADB device serial (required when multiple devices are connected)")
	return cmd
}

func newMITMAndroidPatchAPKCmd(rt *cliRuntime) *cobra.Command {
	var (
		serial     string
		pkg        string
		apkPath    string
		outputPath string
		install    bool
	)
	cmd := &cobra.Command{
		Use:   "patch-apk",
		Short: "Patch an APK with Kite Root CA network_security_config and re-sign with debug keystore",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			res, err := svc.PatchAndroidMITMAPK(defaultContext(cmd), mitm.AndroidPatchAPKOptions{
				Serial:     serial,
				Package:    pkg,
				APKPath:    apkPath,
				OutputPath: outputPath,
				Install:    install,
			})
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(res)
			}
			pairs := [][2]string{
				{"Package", res.Package},
				{"Input APK", res.InputAPK},
				{"Output APK", res.OutputAPK},
				{"Split APKs", strconv.Itoa(res.SplitCount)},
				{"Cert Embedded", boolWord(res.CertEmbedded)},
				{"Installed", boolWord(res.Installed)},
			}
			if err := p.printKV(pairs); err != nil {
				return err
			}
			for _, note := range res.Notes {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Note: %s\n", note); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serial, "serial", "", "Target ADB device serial (required when multiple devices are connected)")
	cmd.Flags().StringVar(&pkg, "package", "", "Installed Android package name to pull (and replace when --install is set)")
	cmd.Flags().StringVar(&apkPath, "apk", "", "Local APK path to patch instead of pulling from device")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output path for patched signed APK")
	cmd.Flags().BoolVar(&install, "install", false, "Uninstall original package (if --package set) and install patched APK")
	return cmd
}

func newMITMScopeCmd(rt *cliRuntime) *cobra.Command {
	sc := &cobra.Command{
		Use:   "scope",
		Short: "Manage MITM decryption scope rules",
	}
	sc.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List configured MITM decryption scopes",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.GetMITMStatus(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st.Scopes)
				}
				rows := make([][]string, 0, len(st.Scopes))
				for _, item := range st.Scopes {
					rows = append(rows, []string{
						item.ID,
						strings.Join(item.Domain, ","),
						strings.Join(item.DomainSuffix, ","),
						strings.Join(item.ProcessName, ","),
						strings.Join(item.ClientIP, ","),
					})
				}
				return p.printTable([]string{"ID", "DOMAINS", "SUFFIXES", "PROCESSES", "CLIENT IPS"}, rows)
			},
		},
		newMITMScopeAddCmd(rt),
		&cobra.Command{
			Use:   "remove <id>",
			Short: "Remove a MITM scope rule by ID",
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
				st, err := svc.RemoveMITMScope(defaultContext(cmd), args[0])
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st)
				}
				return p.printKV([][2]string{{"Remaining Scopes", strconv.Itoa(len(st.Scopes))}})
			},
		},
	)
	return sc
}

func newMITMScopeAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		domains    []string
		suffixes   []string
		processes  []string
		processIDs []uint32
		clientIPs  []string
	)
	cmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Add a MITM scope rule (domain, process, or client IP)",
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
			scope := mitm.Scope{
				ID:           args[0],
				Domain:       domains,
				DomainSuffix: suffixes,
				ProcessName:  processes,
				ProcessID:    processIDs,
				ClientIP:     clientIPs,
			}
			st, err := svc.AddMITMScope(defaultContext(cmd), scope)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Scope Added", scope.ID}, {"Total Scopes", strconv.Itoa(len(st.Scopes))}})
		},
	}
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Exact domain to decrypt")
	cmd.Flags().StringSliceVar(&suffixes, "domain-suffix", nil, "Domain suffix to decrypt")
	cmd.Flags().StringSliceVar(&processes, "process", nil, "Process name regex to decrypt")
	var rawPIDs []int
	cmd.Flags().IntSliceVar(&rawPIDs, "pid", nil, "Process ID to decrypt")
	cmd.PreRunE = func(_ *cobra.Command, _ []string) error {
		processIDs = processIDs[:0]
		for _, pid := range rawPIDs {
			if pid <= 0 {
				return fmt.Errorf("pid must be positive: %d", pid)
			}
			processIDs = append(processIDs, uint32(pid))
		}
		return nil
	}
	cmd.Flags().StringSliceVar(&clientIPs, "client-ip", nil, "Client IP or CIDR to decrypt")
	return cmd
}

func newMITMCapturesCmd(rt *cliRuntime) *cobra.Command {
	var filter mitm.CaptureFilter
	cmd := &cobra.Command{
		Use:   "captures",
		Short: "List captured HTTP(S) exchanges",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			res, err := svc.ListMITMCaptures(defaultContext(cmd), filter)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(res)
			}
			rows := make([][]string, 0, len(res.Items))
			for _, item := range res.Items {
				source := item.ProcessName
				if source == "" {
					source = item.ClientIP
				}
				rows = append(rows, []string{
					item.ID,
					time.UnixMilli(item.Timestamp).Format("15:04:05"),
					strconv.Itoa(item.Status),
					item.Method,
					item.Host + item.Path,
					source,
					fmt.Sprintf("%dms", item.DurationMs),
				})
			}
			return p.printTable([]string{"ID", "TIME", "STATUS", "METHOD", "URL", "SOURCE", "DURATION"}, rows)
		},
	}
	cmd.Flags().StringVar(&filter.Process, "process", "", "Filter by exact process name")
	cmd.Flags().StringVar(&filter.ClientIP, "client-ip", "", "Filter by exact client IP")
	cmd.Flags().StringVar(&filter.Domain, "domain", "", "Filter by domain or suffix")
	cmd.Flags().StringVar(&filter.Search, "search", "", "Keyword search across host, path, headers, and body")
	cmd.Flags().IntVar(&filter.Limit, "limit", 100, "Max number of entries to return")
	return cmd
}

func newMITMShowCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "Show full decoded headers and body for a captured request",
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
			entry, err := svc.GetMITMCaptureDetail(defaultContext(cmd), args[0])
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(entry)
			}
			if err := p.printKV([][2]string{
				{"ID", entry.ID},
				{"URL", fmt.Sprintf("%s://%s%s", entry.Scheme, entry.Host, entry.Path)},
				{"Method", entry.Method},
				{"Status", strconv.Itoa(entry.Status)},
				{"Process", entry.ProcessName},
				{"Client IP", entry.ClientIP},
				{"Duration", fmt.Sprintf("%dms", entry.DurationMs)},
				{"Content-Type", entry.ContentType},
			}); err != nil {
				return err
			}
			if entry.DecodedRequestBody != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n--- Request Body ---\n%s\n", entry.DecodedRequestBody)
			}
			if entry.DecodedResponseBody != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n--- Response Body ---\n%s\n", entry.DecodedResponseBody)
			}
			return nil
		},
	}
}

func newMITMCURLCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "curl <id>",
		Short: "Export a captured request as a runnable curl command",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rt.service()
			if err != nil {
				return err
			}
			curlCmd, err := svc.ExportMITMCURL(defaultContext(cmd), args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), curlCmd)
			return err
		},
	}
}

func newMITMHARCmd(rt *cliRuntime) *cobra.Command {
	var filter mitm.CaptureFilter
	cmd := &cobra.Command{
		Use:   "har",
		Short: "Export captured traffic as HAR 1.2 JSON",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rt.service()
			if err != nil {
				return err
			}
			harText, err := svc.ExportMITMHAR(defaultContext(cmd), filter)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), harText)
			return err
		},
	}
	cmd.Flags().StringVar(&filter.Process, "process", "", "Filter by exact process name")
	cmd.Flags().StringVar(&filter.ClientIP, "client-ip", "", "Filter by exact client IP")
	cmd.Flags().StringVar(&filter.Domain, "domain", "", "Filter by domain or suffix")
	cmd.Flags().StringVar(&filter.Search, "search", "", "Keyword filter")
	return cmd
}

func newMITMClearCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "clear",
		Short: "Clear all in-memory MITM capture entries",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			if err := svc.ClearMITMCaptures(defaultContext(cmd)); err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(map[string]any{"cleared": true})
			}
			return p.printKV([][2]string{{"Cleared", "true"}})
		},
	}
}

func newMITMRewriteCmd(rt *cliRuntime) *cobra.Command {
	rw := &cobra.Command{
		Use:   "rewrite",
		Short: "Manage Surge-style HTTP rewrite rules (redirect, reject, header, mock, body)",
	}
	rw.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List HTTP rewrite rules",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.GetMITMStatus(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st.Rewrites)
				}
				rows := make([][]string, 0, len(st.Rewrites))
				for _, r := range st.Rewrites {
					rows = append(rows, []string{r.ID, boolWord(r.Enabled), r.Type, r.URLRegex, r.Target})
				}
				return p.printTable([]string{"ID", "ENABLED", "TYPE", "URL REGEX", "TARGET"}, rows)
			},
		},
		newMITMRewriteAddCmd(rt),
		newMITMRewriteToggleCmd(rt, "enable", "Enable an HTTP rewrite rule", true),
		newMITMRewriteToggleCmd(rt, "disable", "Disable an HTTP rewrite rule", false),
		&cobra.Command{
			Use:   "remove <id>",
			Short: "Remove an HTTP rewrite rule by ID",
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
				st, err := svc.RemoveMITMRewrite(defaultContext(cmd), args[0])
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st)
				}
				return p.printKV([][2]string{{"Remaining Rewrites", strconv.Itoa(len(st.Rewrites))}})
			},
		},
	)
	return rw
}

func newMITMRewriteToggleCmd(rt *cliRuntime, use, short string, enabled bool) *cobra.Command {
	return &cobra.Command{
		Use:   use + " <id>",
		Short: short,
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
			st, err := svc.ToggleMITMRewrite(defaultContext(cmd), args[0], enabled)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Rewrite ID", args[0]}, {"Enabled", boolWord(enabled)}})
		},
	}
}

func newMITMGroupCmd(rt *cliRuntime) *cobra.Command {
	grp := &cobra.Command{
		Use:   "group",
		Short: "Manage composable MITM dev groups",
	}
	grp.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List MITM dev groups",
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := rt.printer()
				if err != nil {
					return err
				}
				svc, err := rt.service()
				if err != nil {
					return err
				}
				st, err := svc.GetMITMStatus(defaultContext(cmd))
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st.Groups)
				}
				rows := make([][]string, 0, len(st.Groups))
				for _, g := range st.Groups {
					rows = append(rows, []string{g.ID, boolWord(g.Enabled), g.Name, strings.Join(g.Domains, ",")})
				}
				return p.printTable([]string{"ID", "ENABLED", "NAME", "EXTRA DOMAINS"}, rows)
			},
		},
		newMITMGroupAddCmd(rt),
		newMITMGroupToggleCmd(rt, "enable", "Enable a MITM dev group", true),
		newMITMGroupToggleCmd(rt, "disable", "Disable a MITM dev group", false),
		&cobra.Command{
			Use:   "remove <id>",
			Short: "Remove a MITM dev group by ID (child rules become ungrouped)",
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
				st, err := svc.RemoveMITMGroup(defaultContext(cmd), args[0])
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(st)
				}
				return p.printKV([][2]string{{"Remaining Groups", strconv.Itoa(len(st.Groups))}})
			},
		},
	)
	return grp
}

func newMITMGroupAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		name    string
		domains []string
		suffix  []string
		enabled bool
	)
	cmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Create a MITM dev group",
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
			st, err := svc.AddMITMGroup(defaultContext(cmd), mitm.Group{
				ID:           args[0],
				Name:         name,
				Enabled:      enabled,
				Domains:      domains,
				DomainSuffix: suffix,
			})
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Group Added", args[0]}, {"Enabled", boolWord(enabled)}})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Display name")
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Extra exact domain(s) to decrypt")
	cmd.Flags().StringSliceVar(&suffix, "domain-suffix", nil, "Extra domain suffix(es) to decrypt")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "Enable group immediately")
	return cmd
}

func newMITMGroupToggleCmd(rt *cliRuntime, use, short string, enabled bool) *cobra.Command {
	return &cobra.Command{
		Use:   use + " <id>",
		Short: short,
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
			st, err := svc.ToggleMITMGroup(defaultContext(cmd), args[0], enabled)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Group ID", args[0]}, {"Enabled", boolWord(enabled)}})
		},
	}
}

func newMITMSkipMediaCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "skip-media <on|off>",
		Short: "Toggle skipping body buffering for static media responses",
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
			var skip bool
			switch strings.ToLower(strings.TrimSpace(args[0])) {
			case "on", "true", "1":
				skip = true
			case "off", "false", "0":
				skip = false
			default:
				return fmt.Errorf("expected on or off, got %q", args[0])
			}
			st, err := svc.SetMITMSkipMediaBody(defaultContext(cmd), skip)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Skip Media Body", boolWord(st.SkipMediaBody)}})
		},
	}
}

func newMITMRewriteAddCmd(rt *cliRuntime) *cobra.Command {
	var (
		ruleType    string
		name        string
		groupID     string
		matchMode   string
		urlRegex    string
		target      string
		insecure    bool
		status      int
		priority    int
		reqHeaders  []string
		respHeaders []string
		bodyPattern string
		bodyReplace string
		mockBody    string
	)
	cmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Add a new HTTP rewrite or transparent forward rule",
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
			if strings.EqualFold(ruleType, "forward") && !cmd.Flags().Changed("match-mode") {
				matchMode = "prefix"
			}
			rule := mitm.RewriteRule{
				ID:                 args[0],
				Name:               name,
				GroupID:            groupID,
				MatchMode:          matchMode,
				Enabled:            true,
				Type:               ruleType,
				URLRegex:           urlRegex,
				Priority:           priority,
				Status:             status,
				Target:             target,
				InsecureSkipVerify: insecure,
				RequestSet:         parseKVHeaders(reqHeaders),
				ResponseSet:        parseKVHeaders(respHeaders),
				BodyPattern:        bodyPattern,
				BodyReplacement:    bodyReplace,
				MockBody:           mockBody,
			}
			st, err := svc.AddMITMRewrite(defaultContext(cmd), rule)
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(st)
			}
			return p.printKV([][2]string{{"Rewrite Added", rule.ID}, {"Total Rewrites", strconv.Itoa(len(st.Rewrites))}})
		},
	}
	cmd.Flags().StringVar(&ruleType, "type", "redirect", "Rewrite type (forward|redirect|reject|header|mock|body)")
	cmd.Flags().StringVar(&name, "name", "", "Display name")
	cmd.Flags().StringVar(&groupID, "group", "", "Optional MITM dev group ID")
	cmd.Flags().StringVar(&matchMode, "match-mode", "", "URL match mode (prefix|regex; defaults to prefix for forward, regex otherwise)")
	cmd.Flags().StringVar(&urlRegex, "url", "", "URL prefix or regex to match")
	cmd.Flags().StringVar(&target, "target", "", "Forward or redirect target URL")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "Skip TLS verification for forward upstream")
	cmd.Flags().IntVar(&status, "status", 0, "HTTP status code (302/307/403/200)")
	cmd.Flags().IntVar(&priority, "priority", 0, "Execution priority (lower runs first)")
	cmd.Flags().StringArrayVar(&reqHeaders, "req-header", nil, "Request header KEY=VALUE")
	cmd.Flags().StringArrayVar(&respHeaders, "resp-header", nil, "Response header KEY=VALUE")
	cmd.Flags().StringVar(&bodyPattern, "body-pattern", "", "Response body regex pattern")
	cmd.Flags().StringVar(&bodyReplace, "body-replace", "", "Response body replacement")
	cmd.Flags().StringVar(&mockBody, "mock-body", "", "Local mock response body")
	return cmd
}

func parseKVHeaders(items []string) map[string]string {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if key := strings.TrimSpace(k); key != "" {
			out[key] = strings.TrimSpace(v)
		}
	}
	return out
}
