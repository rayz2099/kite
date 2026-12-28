package helper

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/mitm"
)

const coreStopTimeout = 5 * time.Second

var (
	// ErrNilController 表示未提供底层 Core 控制器，Helper 无法处理任何运行态请求。
	ErrNilController = errors.New("helper: nil core controller")
	// ErrUnsupportedPlatform 表示当前操作系统不支持特权 Helper 安装管理。
	ErrUnsupportedPlatform = errors.New("helper: unsupported platform")
)

// CoreController 定义 Helper 对 Core 管理层的极小消费侧接口，使本包与 sing-box 构建标签完全解耦。
type CoreController interface {
	Status(ctx context.Context) (ipc.StatusResponse, error)
	Start(ctx context.Context, profileID string, configJSON []byte) error
	Stop(ctx context.Context) error
	Reload(ctx context.Context, profileID string, configJSON []byte) error
	Validate(ctx context.Context, configJSON []byte) error
	SetMode(ctx context.Context, mode string) error
	Policies(ctx context.Context) ([]ipc.PolicyGroup, error)
	SelectOutbound(ctx context.Context, group string, outbound string) error
	URLTest(ctx context.Context, group string, outbound string, testURL string) (map[string]uint16, error)
	Activity(ctx context.Context) (ipc.ActivityResponse, error)
	MatchRoute(ctx context.Context, target string, port uint16, network string) (ipc.RouteMatchResponse, error)
	MITMStatus(ctx context.Context) (ipc.MITMStatusResponse, error)
	SetMITMEnabled(ctx context.Context, enabled bool) error
	SetMITMPaused(ctx context.Context, paused bool) error
	AddMITMScope(ctx context.Context, scope mitm.Scope) error
	RemoveMITMScope(ctx context.Context, id string) error
	MITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error)
	ClearMITMCaptures(ctx context.Context) error
	MITMCaptureDetail(ctx context.Context, id string) (mitm.Entry, error)
	MITMExportEntries(ctx context.Context, filter mitm.CaptureFilter) ([]mitm.Entry, error)
	UpsertMITMRewrite(ctx context.Context, rule mitm.RewriteRule) error
	RemoveMITMRewrite(ctx context.Context, id string) error
	SyncMITMState(ctx context.Context, scopes []mitm.Scope, rewrites []mitm.RewriteRule, skipMediaBody bool, scopeRestricted bool) error
}

// Config 定义 Helper 守护进程的监听端点与版本标识。
type Config struct {
	SocketAddr string
	Version    string
}

// Service 将本地 IPC 控制请求路由到 CoreController，并统一执行基础参数校验。
type Service struct {
	version  string
	ctrl     CoreController
	elevated func() bool
}

var _ ipc.Handler = (*Service)(nil)

// NewService 构造 Helper IPC 业务处理器，强制校验 CoreController 非空。
func NewService(version string, ctrl CoreController) (*Service, error) {
	if ctrl == nil {
		return nil, ErrNilController
	}

	return &Service{
		version:  version,
		ctrl:     ctrl,
		elevated: isElevated,
	}, nil
}

// Health 返回 Helper 自身进程信息与提权状态，不依赖 Core 是否已启动。
func (s *Service) Health(_ context.Context) (ipc.HealthResponse, error) {
	resp := ipc.HealthResponse{
		Version:  s.version,
		PID:      os.Getpid(),
		Elevated: s.elevated(),
	}
	return resp, nil
}

// Status 查询 Core 当前运行态与生效 Profile 信息。
func (s *Service) Status(ctx context.Context) (ipc.StatusResponse, error) {
	resp, err := s.ctrl.Status(ctx)
	if err != nil {
		return ipc.StatusResponse{}, fmt.Errorf("core status: %w", err)
	}
	return resp, nil
}

// StartCore 校验配置非空后启动 Core。
func (s *Service) StartCore(ctx context.Context, req ipc.StartRequest) error {
	if len(req.ConfigJSON) == 0 {
		return fmt.Errorf("%w: empty config_json", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.Start(ctx, req.ProfileID, req.ConfigJSON); err != nil {
		return fmt.Errorf("start core: %w", err)
	}
	return nil
}

// StopCore 停止当前运行中的 Core。
func (s *Service) StopCore(ctx context.Context) error {
	if err := s.ctrl.Stop(ctx); err != nil {
		return fmt.Errorf("stop core: %w", err)
	}
	return nil
}

// ReloadCore 校验配置非空后以新 Profile 原子重载 Core。
func (s *Service) ReloadCore(ctx context.Context, req ipc.StartRequest) error {
	if len(req.ConfigJSON) == 0 {
		return fmt.Errorf("%w: empty config_json", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.Reload(ctx, req.ProfileID, req.ConfigJSON); err != nil {
		return fmt.Errorf("reload core: %w", err)
	}
	return nil
}

// ValidateCore 对 Draft 配置执行无副作用预检。
func (s *Service) ValidateCore(ctx context.Context, req ipc.ValidateRequest) error {
	if len(req.ConfigJSON) == 0 {
		return fmt.Errorf("%w: empty config_json", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.Validate(ctx, req.ConfigJSON); err != nil {
		return fmt.Errorf("validate core: %w", err)
	}
	return nil
}

// SetMode 校验目标模式非空后切换全局 Outbound Mode。
func (s *Service) SetMode(ctx context.Context, req ipc.ModeRequest) error {
	if req.Mode == "" {
		return fmt.Errorf("%w: empty mode", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.SetMode(ctx, req.Mode); err != nil {
		return fmt.Errorf("set mode: %w", err)
	}
	return nil
}

// Policies 返回当前所有 Policy Group 及其候选 Outbound 与延迟。
func (s *Service) Policies(ctx context.Context) ([]ipc.PolicyGroup, error) {
	groups, err := s.ctrl.Policies(ctx)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	return groups, nil
}

// SelectOutbound 校验策略组与节点名非空后切换选中 Outbound。
func (s *Service) SelectOutbound(ctx context.Context, req ipc.SelectRequest) error {
	if req.Group == "" || req.Outbound == "" {
		return fmt.Errorf("%w: group and outbound are required", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.SelectOutbound(ctx, req.Group, req.Outbound); err != nil {
		return fmt.Errorf("select outbound: %w", err)
	}
	return nil
}

// URLTest 校验至少指定 Policy Group 或 Outbound 后发起延迟测速。
func (s *Service) URLTest(ctx context.Context, req ipc.URLTestRequest) (ipc.URLTestResponse, error) {
	if req.Group == "" && req.Outbound == "" {
		return ipc.URLTestResponse{}, fmt.Errorf("%w: group or outbound is required", ipc.ErrInvalidRequest)
	}
	delays, err := s.ctrl.URLTest(ctx, req.Group, req.Outbound, req.URL)
	if err != nil {
		return ipc.URLTestResponse{}, fmt.Errorf("url test: %w", err)
	}
	return ipc.URLTestResponse{Delays: delays}, nil
}

// Activity 返回当前 Core 的实时流量与连接聚合快照。
func (s *Service) Activity(ctx context.Context) (ipc.ActivityResponse, error) {
	resp, err := s.ctrl.Activity(ctx)
	if err != nil {
		return ipc.ActivityResponse{}, fmt.Errorf("core activity: %w", err)
	}
	return resp, nil
}

// MatchRoute 校验目标地址非空后执行实时路由匹配与 DNS 解析诊断。
func (s *Service) MatchRoute(ctx context.Context, req ipc.RouteMatchRequest) (ipc.RouteMatchResponse, error) {
	if strings.TrimSpace(req.Target) == "" {
		return ipc.RouteMatchResponse{}, fmt.Errorf("%w: target is required", ipc.ErrInvalidRequest)
	}
	resp, err := s.ctrl.MatchRoute(ctx, req.Target, req.Port, req.Network)
	if err != nil {
		return ipc.RouteMatchResponse{}, fmt.Errorf("match route: %w", err)
	}
	return resp, nil
}

// MITMStatus 返回 MITM 解密开关、抓包暂停态、生效范围与缓冲条数。
func (s *Service) MITMStatus(ctx context.Context) (ipc.MITMStatusResponse, error) {
	resp, err := s.ctrl.MITMStatus(ctx)
	if err != nil {
		return ipc.MITMStatusResponse{}, fmt.Errorf("mitm status: %w", err)
	}
	return resp, nil
}

// SetMITMEnabled 实时切换运行中 Core 的 HTTPS 解密开关。
func (s *Service) SetMITMEnabled(ctx context.Context, req ipc.MITMToggleRequest) error {
	if err := s.ctrl.SetMITMEnabled(ctx, req.Enabled); err != nil {
		return fmt.Errorf("set mitm enabled: %w", err)
	}
	return nil
}

// SetMITMPaused 暂停或恢复向内存缓冲区追加新抓包条目。
func (s *Service) SetMITMPaused(ctx context.Context, req ipc.MITMToggleRequest) error {
	if err := s.ctrl.SetMITMPaused(ctx, req.Enabled); err != nil {
		return fmt.Errorf("set mitm paused: %w", err)
	}
	return nil
}

// AddMITMScope 校验格式合法性后向运行中 Core 热添加一条抓包范围。
func (s *Service) AddMITMScope(ctx context.Context, scope mitm.Scope) error {
	if err := mitm.ValidateScope(scope); err != nil {
		return fmt.Errorf("%w: %w", ipc.ErrInvalidRequest, err)
	}
	if err := s.ctrl.AddMITMScope(ctx, scope); err != nil {
		return fmt.Errorf("add mitm scope: %w", err)
	}
	return nil
}

// RemoveMITMScope 校验 ID 非空后从运行中 Core 热移除指定抓包范围。
func (s *Service) RemoveMITMScope(ctx context.Context, req ipc.MITMRemoveScopeRequest) error {
	if strings.TrimSpace(req.ID) == "" {
		return fmt.Errorf("%w: scope id is required", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.RemoveMITMScope(ctx, req.ID); err != nil {
		return fmt.Errorf("remove mitm scope: %w", err)
	}
	return nil
}

// UpsertMITMRewrite 校验规则合法性后向运行中 Core 热更新或安装一条 HTTP 重写规则。
func (s *Service) UpsertMITMRewrite(ctx context.Context, rule mitm.RewriteRule) error {
	if err := mitm.ValidateRewriteRule(rule); err != nil {
		return fmt.Errorf("%w: %w", ipc.ErrInvalidRequest, err)
	}
	if err := s.ctrl.UpsertMITMRewrite(ctx, rule); err != nil {
		return fmt.Errorf("upsert mitm rewrite: %w", err)
	}
	return nil
}

// RemoveMITMRewrite 校验 ID 非空后从运行中 Core 热卸载指定 HTTP 重写规则。
func (s *Service) RemoveMITMRewrite(ctx context.Context, req ipc.MITMRemoveRewriteRequest) error {
	if strings.TrimSpace(req.ID) == "" {
		return fmt.Errorf("%w: rewrite id is required", ipc.ErrInvalidRequest)
	}
	if err := s.ctrl.RemoveMITMRewrite(ctx, req.ID); err != nil {
		return fmt.Errorf("remove mitm rewrite: %w", err)
	}
	return nil
}

// SyncMITMState 将生效的 Scopes、已编译 Rewrites、媒体跳过策略与白名单限制态原子同步到运行中 Core。
func (s *Service) SyncMITMState(ctx context.Context, req ipc.MITMSyncStateRequest) error {
	if err := s.ctrl.SyncMITMState(ctx, req.Scopes, req.Rewrites, req.SkipMediaBody, req.ScopeRestricted); err != nil {
		return fmt.Errorf("sync mitm state: %w", err)
	}
	return nil
}

// MITMCaptures 按组合筛选条件查询内存抓包摘要及三栏树统计。
func (s *Service) MITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	resp, err := s.ctrl.MITMCaptures(ctx, filter)
	if err != nil {
		return mitm.CaptureListResult{}, fmt.Errorf("mitm captures: %w", err)
	}
	return resp, nil
}

// ClearMITMCaptures 清空当前抓包内存缓冲区。
func (s *Service) ClearMITMCaptures(ctx context.Context) error {
	if err := s.ctrl.ClearMITMCaptures(ctx); err != nil {
		return fmt.Errorf("clear mitm captures: %w", err)
	}
	return nil
}

// MITMCaptureDetail 校验条目 ID 非空后读取单条完整抓包详情。
func (s *Service) MITMCaptureDetail(ctx context.Context, req ipc.MITMCaptureDetailRequest) (mitm.Entry, error) {
	if strings.TrimSpace(req.ID) == "" {
		return mitm.Entry{}, fmt.Errorf("%w: capture id is required", ipc.ErrInvalidRequest)
	}
	entry, err := s.ctrl.MITMCaptureDetail(ctx, req.ID)
	if err != nil {
		return mitm.Entry{}, fmt.Errorf("mitm capture detail: %w", err)
	}
	return entry, nil
}

// MITMExportEntries 按筛选条件拉取完整抓包记录集合供 HAR 导出。
func (s *Service) MITMExportEntries(ctx context.Context, filter mitm.CaptureFilter) ([]mitm.Entry, error) {
	entries, err := s.ctrl.MITMExportEntries(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("mitm export entries: %w", err)
	}
	return entries, nil
}

// Run 启动 Helper IPC 服务端并阻塞至 ctx 取消；退出前强制停止 Core 以释放 TUN 与路由资源。
func Run(ctx context.Context, cfg Config, ctrl CoreController, logger *slog.Logger) error {
	if ctrl == nil {
		return ErrNilController
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	svc, err := NewService(cfg.Version, ctrl)
	if err != nil {
		return err
	}

	addr := cmp.Or(cfg.SocketAddr, ipc.DefaultEndpoint)
	srv := ipc.NewServer(addr, svc, logger)
	serveErr := srv.Serve(ctx)

	baseCtx := context.WithoutCancel(ctx)
	stopCtx, cancel := context.WithTimeout(baseCtx, coreStopTimeout)
	defer cancel()

	stopErr := ctrl.Stop(stopCtx)
	if stopErr != nil {
		stopErr = fmt.Errorf("stop core on shutdown: %w", stopErr)
	}

	return errors.Join(serveErr, stopErr)
}
