package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/app"
)

func newStatusCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show Kite runtime, helper, and active profile status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			svc, err := rt.service()
			if err != nil {
				return err
			}
			state, err := svc.GetState(defaultContext(cmd))
			if err != nil {
				return err
			}
			if p.isJSON() {
				return p.printJSON(state)
			}
			return printAppStateText(p, state)
		},
	}
}

func newStartCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "start",
		Short: "Start the sing-box proxy core",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCoreStatusAction(rt, cmd, func(svc *app.KiteService) (app.CoreStatus, error) {
				return svc.StartCore(defaultContext(cmd))
			})
		},
	}
}

func newStopCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop the sing-box proxy core",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCoreStatusAction(rt, cmd, func(svc *app.KiteService) (app.CoreStatus, error) {
				return svc.StopCore(defaultContext(cmd))
			})
		},
	}
}

func newRestartCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "restart",
		Short: "Restart the sing-box proxy core",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCoreStatusAction(rt, cmd, func(svc *app.KiteService) (app.CoreStatus, error) {
				ctx := defaultContext(cmd)
				state, err := svc.GetState(ctx)
				if err != nil {
					return app.CoreStatus{}, err
				}
				if state.Core.Running {
					if _, err := svc.StopCore(ctx); err != nil {
						return app.CoreStatus{}, err
					}
				}
				return svc.StartCore(ctx)
			})
		},
	}
}

func newModeCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "mode [rule|global|direct]",
		Short: "Get or set the outbound routing mode",
		Args:  cobra.MaximumNArgs(1),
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
			if len(args) == 0 {
				state, err := svc.GetState(ctx)
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(map[string]string{"mode": state.Core.Mode})
				}
				return p.printKV([][2]string{{"Mode", state.Core.Mode}})
			}
			status, err := svc.SetMode(ctx, args[0])
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(status)
			}
			return printCoreStatusText(p, status)
		},
	}
}

func newTUNCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "tun [on|off]",
		Short: "Get or toggle TUN mode",
		Args:  cobra.MaximumNArgs(1),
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
			if len(args) == 0 {
				state, err := svc.GetState(ctx)
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(map[string]bool{"tunEnabled": state.Core.TUNEnabled})
				}
				return p.printKV([][2]string{{"TUN", boolWord(state.Core.TUNEnabled)}})
			}
			enabled, err := parseToggle(args[0])
			if err != nil {
				return err
			}
			status, err := svc.SetTUNEnabled(ctx, enabled)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(status)
			}
			return printCoreStatusText(p, status)
		},
	}
}

func newSysProxyCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "sysproxy [on|off]",
		Short: "Get or toggle OS system proxy",
		Args:  cobra.MaximumNArgs(1),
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
			if len(args) == 0 {
				state, err := svc.GetState(ctx)
				if err != nil {
					return err
				}
				if p.isJSON() {
					return p.printJSON(map[string]bool{"systemProxyEnabled": state.SystemProxyEnabled})
				}
				return p.printKV([][2]string{{"System Proxy", boolWord(state.SystemProxyEnabled)}})
			}
			enabled, err := parseToggle(args[0])
			if err != nil {
				return err
			}
			status, err := svc.SetSystemProxyEnabled(ctx, enabled)
			if err != nil {
				return err
			}
			rt.notifyGUI()
			if p.isJSON() {
				return p.printJSON(status)
			}
			return printCoreStatusText(p, status)
		},
	}
}

func runCoreStatusAction(rt *cliRuntime, _ *cobra.Command, fn func(svc *app.KiteService) (app.CoreStatus, error)) error {
	p, err := rt.printer()
	if err != nil {
		return err
	}
	svc, err := rt.service()
	if err != nil {
		return err
	}
	status, err := fn(svc)
	if err != nil {
		return err
	}
	rt.notifyGUI()
	if p.isJSON() {
		return p.printJSON(status)
	}
	return printCoreStatusText(p, status)
}

func printAppStateText(p *printer, st app.AppState) error {
	helperState := "stopped"
	if !st.Core.HelperInstalled {
		helperState = "not installed"
	} else if st.Core.HelperRunning {
		helperState = "running"
	}
	if st.HelperVersion != "" {
		helperState += " (" + st.HelperVersion + ")"
	}
	if st.HelperNeedsUpdate {
		helperState += " [needs update]"
	}

	coreState := "stopped"
	if st.Core.Running {
		coreState = "running"
	}

	activeProfile := "(none)"
	if st.Core.ActiveProfileName != "" || st.Core.ActiveProfileID != "" {
		activeProfile = fmt.Sprintf("%s (%s)", st.Core.ActiveProfileName, st.Core.ActiveProfileID)
	}

	rows := [][2]string{
		{"Version", st.Version},
		{"Helper", helperState},
		{"Core", coreState},
		{"Mode", st.Core.Mode},
		{"TUN", boolWord(st.Core.TUNEnabled)},
		{"System Proxy", boolWord(st.SystemProxyEnabled)},
		{"Active Profile", activeProfile},
	}
	if st.Core.LastError != "" {
		rows = append(rows, [2]string{"Last Error", st.Core.LastError})
	}
	if len(st.Groups) > 0 {
		summaries := make([]string, 0, len(st.Groups))
		for _, g := range st.Groups {
			summaries = append(summaries, fmt.Sprintf("%s=%s", g.Tag, g.Now))
		}
		rows = append(rows, [2]string{"Groups", strings.Join(summaries, ", ")})
	}
	return p.printKV(rows)
}

func printCoreStatusText(p *printer, status app.CoreStatus) error {
	coreState := "stopped"
	if status.Running {
		coreState = "running"
	}
	rows := [][2]string{
		{"Core", coreState},
		{"Mode", status.Mode},
		{"TUN", boolWord(status.TUNEnabled)},
		{"System Proxy", boolWord(status.SystemProxyEnabled)},
		{"Helper Running", boolWord(status.HelperRunning)},
	}
	if status.ActiveProfileID != "" {
		rows = append(rows, [2]string{"Active Profile", fmt.Sprintf("%s (%s)", status.ActiveProfileName, status.ActiveProfileID)})
	}
	if status.LastError != "" {
		rows = append(rows, [2]string{"Last Error", status.LastError})
	}
	return p.printKV(rows)
}
