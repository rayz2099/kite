package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/rayz2099/kite/internal/core"
	"github.com/rayz2099/kite/internal/helper"
	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/logging"
	"github.com/rayz2099/kite/internal/mitm"
)

var defaultHelperVersion = "0.0.19"

// coreAdapter 将 core.Manager 适配为 helper.CoreController，使 helper 与 sing-box 构建标签完全隔离。
type coreAdapter struct {
	mgr *core.Manager
}

var _ helper.CoreController = (*coreAdapter)(nil)

func (a *coreAdapter) Status(_ context.Context) (ipc.StatusResponse, error) {
	st := a.mgr.Status()
	return ipc.StatusResponse{
		Running:       st.Running,
		Mode:          st.Mode,
		Modes:         st.Modes,
		TUNEnabled:    st.TUNEnabled,
		ActiveProfile: st.ActiveProfile,
		StartedAt:     st.StartedAt,
		LastError:     st.LastError,
	}, nil
}

func (a *coreAdapter) Start(ctx context.Context, profileID string, configJSON []byte) error {
	err := a.mgr.Start(ctx, profileID, configJSON)
	return mapCoreError(err)
}

func (a *coreAdapter) Stop(ctx context.Context) error {
	err := a.mgr.Stop(ctx)
	if errors.Is(err, core.ErrNotRunning) {
		// 守护进程退出时若 Core 本就未运行，视为幂等成功以避免误报关机错误。
		return nil
	}
	return mapCoreError(err)
}

func (a *coreAdapter) Reload(ctx context.Context, profileID string, configJSON []byte) error {
	err := a.mgr.Reload(ctx, profileID, configJSON)
	return mapCoreError(err)
}

func (a *coreAdapter) Validate(ctx context.Context, configJSON []byte) error {
	err := a.mgr.Validate(ctx, configJSON)
	if err != nil {
		return fmt.Errorf("%w: %w", ipc.ErrInvalidRequest, err)
	}
	return nil
}

func (a *coreAdapter) SetMode(_ context.Context, mode string) error {
	err := a.mgr.SetMode(mode)
	return mapCoreError(err)
}

func (a *coreAdapter) Policies(_ context.Context) ([]ipc.PolicyGroup, error) {
	groups, err := a.mgr.PolicyGroups()
	if err != nil {
		return nil, mapCoreError(err)
	}
	out := make([]ipc.PolicyGroup, 0, len(groups))
	for _, g := range groups {
		item := ipc.PolicyGroup{
			Tag:    g.Tag,
			Type:   g.Type,
			Now:    g.Now,
			All:    g.All,
			Delays: g.Delays,
		}
		out = append(out, item)
	}
	return out, nil
}

func (a *coreAdapter) SelectOutbound(_ context.Context, group, outbound string) error {
	err := a.mgr.SelectOutbound(group, outbound)
	return mapCoreError(err)
}

func (a *coreAdapter) URLTest(ctx context.Context, group, outbound, testURL string) (map[string]uint16, error) {
	if group != "" {
		delays, err := a.mgr.URLTestGroup(ctx, group, testURL)
		if err != nil {
			return nil, mapCoreError(err)
		}
		return delays, nil
	}

	delay, err := a.mgr.URLTestOutbound(ctx, outbound, testURL)
	if err != nil {
		return nil, mapCoreError(err)
	}
	return map[string]uint16{outbound: delay}, nil
}

func (a *coreAdapter) Activity(_ context.Context) (ipc.ActivityResponse, error) {
	snap := a.mgr.Activity()
	return ipc.ActivityResponse{
		Running:           snap.Running,
		UploadRate:        snap.UploadRate,
		DownloadRate:      snap.DownloadRate,
		TotalUpload:       snap.TotalUpload,
		TotalDownload:     snap.TotalDownload,
		DirectBytes:       snap.DirectBytes,
		ProxyBytes:        snap.ProxyBytes,
		ActiveConnections: snap.ActiveConnections,
		Connections:       mapCoreConnections(snap.Connections),
		RecentConnections: mapCoreConnections(snap.RecentConnections),
		ByClient:          mapCoreBuckets(snap.ByClient),
		ByDomain:          mapCoreBuckets(snap.ByDomain),
		ByPolicy:          mapCoreBuckets(snap.ByPolicy),
	}, nil
}

func (a *coreAdapter) MatchRoute(
	ctx context.Context,
	target string,
	port uint16,
	network string,
) (ipc.RouteMatchResponse, error) {
	res, err := a.mgr.MatchRoute(ctx, target, port, network)
	if err != nil {
		return ipc.RouteMatchResponse{}, mapCoreError(err)
	}
	return ipc.RouteMatchResponse{
		Target:      res.Target,
		Host:        res.Host,
		Port:        res.Port,
		Network:     res.Network,
		Mode:        res.Mode,
		MatchedRule: res.MatchedRule,
		Action:      res.Action,
		Outbound:    res.Outbound,
		Chain:       res.Chain,
		ResolvedIPs: res.ResolvedIPs,
		DNSError:    res.DNSError,
		ElapsedMs:   res.ElapsedMs,
	}, nil
}

func (a *coreAdapter) MITMStatus(_ context.Context) (ipc.MITMStatusResponse, error) {
	enabled, paused, scopes, captureCount := a.mgr.MITMStatus()
	return ipc.MITMStatusResponse{
		Enabled:      enabled,
		Paused:       paused,
		Scopes:       scopes,
		CaptureCount: captureCount,
	}, nil
}

func (a *coreAdapter) SetMITMEnabled(_ context.Context, enabled bool) error {
	return mapCoreError(a.mgr.SetMITMEnabled(enabled))
}

func (a *coreAdapter) SetMITMPaused(_ context.Context, paused bool) error {
	a.mgr.SetMITMPaused(paused)
	return nil
}

func (a *coreAdapter) AddMITMScope(_ context.Context, scope mitm.Scope) error {
	return mapCoreError(a.mgr.AddMITMScope(scope))
}

func (a *coreAdapter) RemoveMITMScope(_ context.Context, id string) error {
	return mapCoreError(a.mgr.RemoveMITMScope(id))
}

func (a *coreAdapter) MITMCaptures(_ context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	return a.mgr.MITMCaptures(filter), nil
}

func (a *coreAdapter) ClearMITMCaptures(_ context.Context) error {
	a.mgr.ClearMITMCaptures()
	return nil
}

func (a *coreAdapter) MITMCaptureDetail(_ context.Context, id string) (mitm.Entry, error) {
	entry, err := a.mgr.MITMCaptureDetail(id)
	if err != nil {
		return mitm.Entry{}, mapCoreError(err)
	}
	return entry, nil
}

func (a *coreAdapter) MITMExportEntries(_ context.Context, filter mitm.CaptureFilter) ([]mitm.Entry, error) {
	return a.mgr.MITMExportEntries(filter), nil
}

func (a *coreAdapter) UpsertMITMRewrite(_ context.Context, rule mitm.RewriteRule) error {
	return mapCoreError(a.mgr.UpsertMITMRewrite(rule))
}

func (a *coreAdapter) RemoveMITMRewrite(_ context.Context, id string) error {
	return mapCoreError(a.mgr.RemoveMITMRewrite(id))
}

func (a *coreAdapter) SyncMITMState(_ context.Context, scopes []mitm.Scope, rewrites []mitm.RewriteRule, skipMediaBody bool, scopeRestricted bool) error {
	return mapCoreError(a.mgr.SyncMITMState(scopes, rewrites, skipMediaBody, scopeRestricted))
}

func mapCoreConnections(in []core.ConnectionSummary) []ipc.ConnectionSummary {
	out := make([]ipc.ConnectionSummary, 0, len(in))
	for _, c := range in {
		out = append(out, ipc.ConnectionSummary{
			ID:       c.ID,
			Host:     c.Host,
			Process:  c.Process,
			Rule:     c.Rule,
			Outbound: c.Outbound,
			Chain:    c.Chain,
			Network:  c.Network,
			Upload:   c.Upload,
			Download: c.Download,
			Start:    c.Start,
		})
	}
	return out
}

func mapCoreBuckets(in []core.TrafficBucket) []ipc.TrafficBucket {
	out := make([]ipc.TrafficBucket, 0, len(in))
	for _, b := range in {
		out = append(out, ipc.TrafficBucket{
			Name:        b.Name,
			Upload:      b.Upload,
			Download:    b.Download,
			Total:       b.Total,
			Connections: b.Connections,
		})
	}
	return out
}

func mapCoreError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, core.ErrNotRunning):
		return fmt.Errorf("%w: %w", ipc.ErrNotRunning, err)
	case errors.Is(err, core.ErrAlreadyRunning),
		errors.Is(err, core.ErrMITMUnavailable),
		errors.Is(err, mitm.ErrScopeExists),
		errors.Is(err, mitm.ErrRewriteExists):
		return fmt.Errorf("%w: %w", ipc.ErrConflict, err)
	case errors.Is(err, mitm.ErrCaptureNotFound),
		errors.Is(err, mitm.ErrScopeNotFound),
		errors.Is(err, mitm.ErrRewriteNotFound):
		return fmt.Errorf("%w: %w", ipc.ErrNotFound, err)
	case errors.Is(err, core.ErrInvalidMode),
		errors.Is(err, core.ErrInvalidTarget),
		errors.Is(err, core.ErrGroupNotFound),
		errors.Is(err, core.ErrOutboundNotFound),
		errors.Is(err, core.ErrNotSelectable),
		errors.Is(err, mitm.ErrInvalidConfig):
		return fmt.Errorf("%w: %w", ipc.ErrInvalidRequest, err)
	default:
		return err
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "kite-helper: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// 兼容 launchd plist 与 Windows Service 注册时传入的前置 "helper" 子命令参数。
	if len(args) > 0 && args[0] == "helper" {
		args = args[1:]
	}

	fs := flag.NewFlagSet("kite-helper", flag.ContinueOnError)
	socketAddr := fs.String("socket", ipc.DefaultEndpoint, "local IPC socket/pipe endpoint")
	version := fs.String("version", defaultHelperVersion, "helper version string")
	logFile := fs.String("log-file", "", "path to helper log file")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	resolvedLogPath := *logFile
	if resolvedLogPath == "" {
		defaultPath, err := logging.DefaultHelperLogPath()
		if err != nil {
			return fmt.Errorf("resolve helper log path: %w", err)
		}
		resolvedLogPath = defaultPath
	}

	logCfg := logging.Config{
		FilePath: resolvedLogPath,
		Level:    logging.LevelInfo,
		Format:   logging.FormatText,
	}
	logMgr, err := logging.New(logCfg)
	if err != nil {
		return fmt.Errorf("init helper logger: %w", err)
	}
	defer func() {
		_ = logMgr.Close()
	}()
	logger := logMgr.Slog()
	mgr := core.New(logger)
	adapter := &coreAdapter{mgr: mgr}

	cfg := helper.Config{
		SocketAddr: *socketAddr,
		Version:    *version,
	}
	logger.Info("starting kite-helper", slog.String("socket", cfg.SocketAddr), slog.String("version", cfg.Version))
	return runHelperProcess(cfg, adapter, logger)
}
