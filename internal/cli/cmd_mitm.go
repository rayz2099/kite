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
		newMITMScopeCmd(rt),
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
		&cobra.Command{
			Use:   "export",
			Short: "Print PEM-encoded Root CA certificate to stdout",
			RunE: func(cmd *cobra.Command, _ []string) error {
				svc, err := rt.service()
				if err != nil {
					return err
				}
				pemText, err := svc.ExportMITMCACertPEM(defaultContext(cmd))
				if err != nil {
					return err
				}
				_, err = fmt.Fprint(cmd.OutOrStdout(), pemText)
				return err
			},
		},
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
		domains      []string
		suffixes     []string
		processes    []string
		processIDs   []uint32
		clientIPs    []string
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
