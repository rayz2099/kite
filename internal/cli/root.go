package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rayz2099/kite/internal/app"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

// ReloadTriggerFile 是 CLI 修改状态后通知运行中 GUI 刷新的信号文件名。
const ReloadTriggerFile = ".gui-reload"

const defaultMacOSSymlinkTarget = "/usr/local/bin/kite"

// Options 配置无头 CLI 的默认入口参数、服务工厂与输入输出流，便于单测注入隔离依赖。
type Options struct {
	Version        string
	DefaultSocket  string
	DefaultDataDir string
	Stdout         io.Writer
	Stderr         io.Writer
	ServiceFactory func(cfg RuntimeConfig) (*app.KiteService, io.Closer, error)
}

// RuntimeConfig 汇总 CLI 延迟初始化 KiteService 所需的运行参数。
type RuntimeConfig struct {
	SocketAddr string
	DataDir    string
	HelperBin  string
	Version    string
}

type cliRuntime struct {
	opts       Options
	outputFmt  string
	socketAddr string
	dataDir    string
	helperBin  string

	svc    *app.KiteService
	closer io.Closer
}

// ShouldRunCLI 判断主进程启动参数是否应进入无头 CLI 模式；无任何子命令/帮助/版本参数时启动桌面 GUI。
func ShouldRunCLI(args []string) bool {
	expectFlagValue := false
	for _, arg := range args {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "" {
			continue
		}
		if expectFlagValue {
			expectFlagValue = false
			continue
		}
		switch trimmed {
		case "-h", "--help", "-v", "--version":
			return true
		case "--socket", "-socket", "--data-dir", "-data-dir", "--helper-bin", "-helper-bin", "--output", "-o":
			expectFlagValue = true
			continue
		}
		// 带值的 `--flag=value` 形式或未知选项仅当无后续位置参数时保持原行为，不误判其值为子命令。
		if strings.HasPrefix(trimmed, "-") {
			continue
		}
		return true
	}
	return false
}

// Execute 使用给定命令行参数与配置运行 Kite CLI。
func Execute(args []string, opts Options) error {
	cmd, cleanup := NewRootCmd(opts)
	defer cleanup()
	cmd.SetArgs(args)
	return cmd.Execute()
}

// NewRootCmd 构建覆盖 Kite 全部能力的 Cobra 根命令树，并返回退出前的资源清理函数。
func NewRootCmd(opts Options) (*cobra.Command, func()) {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	opts.DefaultSocket = cmp.Or(strings.TrimSpace(opts.DefaultSocket), ipc.DefaultEndpoint)
	opts.Version = cmp.Or(strings.TrimSpace(opts.Version), app.DefaultVersion)

	rt := &cliRuntime{opts: opts}

	root := &cobra.Command{
		Use:           "kite",
		Short:         "Kite desktop proxy controller CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       opts.Version,
	}
	root.SetOut(opts.Stdout)
	root.SetErr(opts.Stderr)

	pflags := root.PersistentFlags()
	pflags.StringVarP(&rt.outputFmt, "output", "o", outputText, "Output format (text|json)")
	pflags.StringVar(&rt.socketAddr, "socket", opts.DefaultSocket, "Local IPC endpoint of kite-helper")
	pflags.StringVar(&rt.dataDir, "data-dir", opts.DefaultDataDir, "Directory for profiles and subscriptions")
	pflags.StringVar(&rt.helperBin, "helper-bin", "", "Explicit path to kite-helper binary")

	root.AddCommand(
		newStatusCmd(rt),
		newStartCmd(rt),
		newStopCmd(rt),
		newRestartCmd(rt),
		newModeCmd(rt),
		newTUNCmd(rt),
		newSysProxyCmd(rt),
		newSubCmd(rt),
		newPolicyCmd(rt),
		newRuleCmd(rt),
		newDNSCmd(rt),
		newRuleSetCmd(rt),
		newMITMCmd(rt),
		newMCPCmd(rt),
		newSkillCmd(rt),
		newActivityCmd(rt),
		newLogsCmd(rt),
		newSettingsCmd(rt),
		newHelperCmd(rt),
		newUpdateCmd(rt),
		newVersionCmd(rt),
		newCLIInstallCmd(rt),
	)

	return root, rt.close
}

func (rt *cliRuntime) close() {
	if rt.closer != nil {
		_ = rt.closer.Close()
		rt.closer = nil
	}
}

func (rt *cliRuntime) printer() (*printer, error) {
	return newPrinter(rt.opts.Stdout, rt.outputFmt)
}

func (rt *cliRuntime) resolveDataDir() (string, error) {
	if trimmed := strings.TrimSpace(rt.dataDir); trimmed != "" {
		return trimmed, nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "kite"), nil
}

func (rt *cliRuntime) service() (*app.KiteService, error) {
	if rt.svc != nil {
		return rt.svc, nil
	}

	resolvedDir, err := rt.resolveDataDir()
	if err != nil {
		return nil, err
	}
	rc := RuntimeConfig{
		SocketAddr: cmp.Or(strings.TrimSpace(rt.socketAddr), rt.opts.DefaultSocket),
		DataDir:    resolvedDir,
		HelperBin:  strings.TrimSpace(rt.helperBin),
		Version:    rt.opts.Version,
	}

	if rt.opts.ServiceFactory != nil {
		svc, closer, err := rt.opts.ServiceFactory(rc)
		if err != nil {
			return nil, err
		}
		rt.svc = svc
		rt.closer = closer
		return svc, nil
	}

	svc, closer, err := buildDefaultService(rc)
	if err != nil {
		return nil, err
	}
	rt.svc = svc
	rt.closer = closer
	return svc, nil
}

// notifyGUI 在 CLI 完成变更型操作后更新 <dataDir>/.gui-reload，唤醒正在运行的桌面端刷新托盘与前端状态。
func (rt *cliRuntime) notifyGUI() {
	dir, err := rt.resolveDataDir()
	if err != nil || dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	triggerPath := filepath.Join(dir, ReloadTriggerFile)
	payload := []byte(strconv.FormatInt(time.Now().UnixNano(), 10) + "\n")
	_ = os.WriteFile(triggerPath, payload, 0o600)
}

func buildDefaultService(rc RuntimeConfig) (*app.KiteService, io.Closer, error) {
	store, err := profile.NewStore(rc.DataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("init profile store: %w", err)
	}
	guiLogPath, err := logging.DefaultGUILogPath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve gui log path: %w", err)
	}
	helperLogPath, err := logging.DefaultHelperLogPath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve helper log path: %w", err)
	}

	ipcClient := ipc.NewClient(rc.SocketAddr)
	svc, err := app.NewKiteService(app.Config{
		IPCClient:     ipcClient,
		Store:         store,
		Fetcher:       subscription.NewFetcher(nil),
		Logger:        slog.New(slog.DiscardHandler),
		Version:       rc.Version,
		HelperBinary:  rc.HelperBin,
		LogDir:        filepath.Dir(guiLogPath),
		GUILogPath:    guiLogPath,
		HelperLogPath: helperLogPath,
	})
	if err != nil {
		ipcClient.CloseIdleConnections()
		return nil, nil, fmt.Errorf("init kite service: %w", err)
	}

	return svc, closerFunc(func() error {
		closeErr := svc.Close(context.Background())
		ipcClient.CloseIdleConnections()
		return closeErr
	}), nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func newVersionCmd(rt *cliRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print Kite version information",
		RunE: func(_ *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			info := map[string]string{
				"version": rt.opts.Version,
				"os":      runtime.GOOS,
				"arch":    runtime.GOARCH,
			}
			if p.isJSON() {
				return p.printJSON(info)
			}
			return p.printKV([][2]string{
				{"Version", info["version"]},
				{"Platform", info["os"] + "/" + info["arch"]},
			})
		},
	}
}

func newCLIInstallCmd(rt *cliRuntime) *cobra.Command {
	var linkPath string
	cmd := &cobra.Command{
		Use:   "cli-install",
		Short: "Install Kite CLI command into system PATH (macOS symlink helper)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := rt.printer()
			if err != nil {
				return err
			}
			execPath, err := os.Executable()
			if err != nil {
				return fmt.Errorf("locate current executable: %w", err)
			}
			if resolved, evalErr := filepath.EvalSymlinks(execPath); evalErr == nil && resolved != "" {
				execPath = resolved
			}

			switch runtime.GOOS {
			case "darwin":
				target := cmp.Or(strings.TrimSpace(linkPath), defaultMacOSSymlinkTarget)
				if err := installSymlink(execPath, target); err != nil {
					return err
				}
				return printCLIInstallResult(p, map[string]string{
					"status":     "installed",
					"platform":   runtime.GOOS,
					"executable": execPath,
					"path":       target,
				})
			case "linux":
				return printCLIInstallResult(p, map[string]string{
					"status":     "builtin",
					"platform":   runtime.GOOS,
					"executable": execPath,
					"path":       "/usr/bin/kite",
					"note":       "Linux packages already expose /usr/bin/kite in PATH",
				})
			default:
				return printCLIInstallResult(p, map[string]string{
					"status":     "manual",
					"platform":   runtime.GOOS,
					"executable": execPath,
					"note":       "Use the bundled kite-cli.exe on Windows PATH",
				})
			}
		},
	}
	cmd.Flags().StringVar(&linkPath, "target", defaultMacOSSymlinkTarget, "Symlink destination on macOS")
	return cmd
}

func installSymlink(execPath, target string) error {
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("prepare target dir %s: %w", parent, err)
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(target)
		} else {
			return fmt.Errorf("target %s already exists and is not a symlink", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s: %w", target, err)
	}
	if err := os.Symlink(execPath, target); err != nil {
		return fmt.Errorf("create symlink %s -> %s: %w (try sudo if permission denied)", target, execPath, err)
	}
	return nil
}

func printCLIInstallResult(p *printer, res map[string]string) error {
	if p.isJSON() {
		return p.printJSON(res)
	}
	rows := [][2]string{
		{"Status", res["status"]},
		{"Platform", res["platform"]},
		{"Executable", res["executable"]},
	}
	if res["path"] != "" {
		rows = append(rows, [2]string{"PATH Entry", res["path"]})
	}
	if res["note"] != "" {
		rows = append(rows, [2]string{"Note", res["note"]})
	}
	return p.printKV(rows)
}

func defaultContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
