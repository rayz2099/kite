package ipc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rayz2099/kite/internal/mitm"
)

const (
	// PathHealth 为 Helper 健康检查端点，用于探活与确认提权状态。
	PathHealth = "/v1/health"
	// PathStatus 为 Core 运行态查询端点。
	PathStatus = "/v1/status"
	// PathCoreStart 为启动 Core 的端点。
	PathCoreStart = "/v1/core/start"
	// PathCoreStop 为停止 Core 的端点。
	PathCoreStop = "/v1/core/stop"
	// PathCoreReload 为热重载 Core 配置的端点。
	PathCoreReload = "/v1/core/reload"
	// PathCoreValidate 为校验 Draft 配置合法性的端点。
	PathCoreValidate = "/v1/core/validate"
	// PathMode 为切换 Outbound Mode 的端点。
	PathMode = "/v1/mode"
	// PathPolicies 为获取 Policy Group 列表的端点。
	PathPolicies = "/v1/policies"
	// PathPoliciesSelect 为切换 Policy Group 选中 Outbound 的端点。
	PathPoliciesSelect = "/v1/policies/select"
	// PathPoliciesTest 为执行 URL Test 延迟测速的端点。
	PathPoliciesTest = "/v1/policies/test"
	// PathActivity 为获取实时流量速率、活跃连接与聚合统计的端点。
	PathActivity = "/v1/activity"
	// PathRouteMatch 为执行实时路由规则匹配与 DNS 解析诊断的端点。
	PathRouteMatch = "/v1/route/match"
)

var (
	// ErrEmptyEndpoint 表示未提供有效的本地 IPC 监听或连接地址。
	ErrEmptyEndpoint = errors.New("ipc: empty endpoint")
	// ErrInvalidRequest 表示客户端请求参数缺失或格式非法。
	ErrInvalidRequest = errors.New("ipc: invalid request")
	// ErrNotRunning 表示当前 Core 未处于运行状态，无法执行目标操作。
	ErrNotRunning = errors.New("ipc: core not running")
	// ErrConflict 表示目标操作与当前运行状态冲突。
	ErrConflict = errors.New("ipc: state conflict")
	// ErrNotFound 表示请求的抓包记录或规则范围不存在。
	ErrNotFound = errors.New("ipc: not found")
	// ErrUnauthorized 表示调用方无权执行该本地控制请求。
	ErrUnauthorized = errors.New("ipc: unauthorized")
	// ErrUnsupportedTransport 表示当前平台尚未启用对应的传输协议实现。
	ErrUnsupportedTransport = errors.New("ipc: unsupported transport")
)

// APIError 表示 Helper IPC 服务端返回的结构化错误，便于客户端区分状态码与错误原因。
type APIError struct {
	StatusCode int
	Message    string
}

// Error 返回包含 HTTP 状态码与服务端描述的错误文本，便于上层统一排障。
func (e *APIError) Error() string {
	return fmt.Sprintf("ipc status %d: %s", e.StatusCode, e.Message)
}

type errorResponse struct {
	Error string `json:"error"`
}

// HealthResponse 描述 Helper 进程的存活状态、版本与提权标识，用于 GUI 判断是否需要安装或拉起 Helper。
type HealthResponse struct {
	Version  string `json:"version"`
	PID      int    `json:"pid"`
	Elevated bool   `json:"elevated"`
}

// StatusResponse 描述 Core 当前运行态与生效 Profile 摘要，供 GUI 与菜单栏同步展示。
type StatusResponse struct {
	Running       bool      `json:"running"`
	Mode          string    `json:"mode"`
	Modes         []string  `json:"modes"`
	TUNEnabled    bool      `json:"tun_enabled"`
	ActiveProfile string    `json:"active_profile"`
	StartedAt     time.Time `json:"started_at"`
	LastError     string    `json:"last_error"`
}

// StartRequest 携带待生效 Profile 标识与完整配置字节，用于启动或原子重载 Core。
type StartRequest struct {
	ProfileID  string `json:"profile_id"`
	ConfigJSON []byte `json:"config_json"`
}

// ValidateRequest 携带待校验的 Draft 配置字节，用于在不中断运行中 Core 的前提下做配置预检。
type ValidateRequest struct {
	ConfigJSON []byte `json:"config_json"`
}

// ModeRequest 指定目标 Outbound Mode（Rule / Global / Direct）。
type ModeRequest struct {
	Mode string `json:"mode"`
}

// PolicyGroup 描述单个策略组的当前选择、候选 Outbound 列表及最近测速延迟。
type PolicyGroup struct {
	Tag    string            `json:"tag"`
	Type   string            `json:"type"`
	Now    string            `json:"now"`
	All    []string          `json:"all"`
	Delays map[string]uint16 `json:"delays,omitempty"`
}

// SelectRequest 指定将某个 Policy Group 切换至目标 Outbound。
type SelectRequest struct {
	Group    string `json:"group"`
	Outbound string `json:"outbound"`
}

// URLTestRequest 指定针对 Policy Group 或单个 Outbound 发起 URL Test 的参数。
type URLTestRequest struct {
	Group    string `json:"group"`
	Outbound string `json:"outbound"`
	URL      string `json:"url"`
}

// URLTestResponse 返回各 Outbound 的测速延迟映射（单位毫秒）。
type URLTestResponse struct {
	Delays map[string]uint16 `json:"delays"`
}

// TrafficBucket 描述按进程、域名或策略维度聚合的流量统计桶。
type TrafficBucket struct {
	Name        string `json:"name"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Total       int64  `json:"total"`
	Connections int    `json:"connections"`
}

// ConnectionSummary 描述单条活跃连接的摘要信息，供 GUI Activity 视图渲染。
type ConnectionSummary struct {
	ID       string   `json:"id"`
	Host     string   `json:"host"`
	Process  string   `json:"process"`
	Rule     string   `json:"rule"`
	Outbound string   `json:"outbound"`
	Chain    []string `json:"chain"`
	Network  string   `json:"network"`
	Upload   int64    `json:"upload"`
	Download int64    `json:"download"`
	Start    string   `json:"start"`
}

// ActivityResponse 返回 Core 当前实时流量、连接摘要与多维度聚合排行。
type ActivityResponse struct {
	Running           bool                `json:"running"`
	UploadRate        int64               `json:"upload_rate"`
	DownloadRate      int64               `json:"download_rate"`
	TotalUpload       int64               `json:"total_upload"`
	TotalDownload     int64               `json:"total_download"`
	DirectBytes       int64               `json:"direct_bytes"`
	ProxyBytes        int64               `json:"proxy_bytes"`
	ActiveConnections int                 `json:"active_connections"`
	Connections       []ConnectionSummary `json:"connections"`
	RecentConnections []ConnectionSummary `json:"recent_connections"`
	ByClient          []TrafficBucket     `json:"by_client"`
	ByDomain          []TrafficBucket     `json:"by_domain"`
	ByPolicy          []TrafficBucket     `json:"by_policy"`
}

// RouteMatchRequest 指定实时路由诊断的目标地址、端口与传输协议。
type RouteMatchRequest struct {
	Target  string `json:"target"`
	Port    uint16 `json:"port,omitempty"`
	Network string `json:"network,omitempty"`
}

// RouteMatchResponse 返回实时路由规则命中、策略链展开与 DNS 解析诊断结果。
type RouteMatchResponse struct {
	Target      string   `json:"target"`
	Host        string   `json:"host"`
	Port        uint16   `json:"port"`
	Network     string   `json:"network"`
	Mode        string   `json:"mode"`
	MatchedRule string   `json:"matched_rule"`
	Action      string   `json:"action"`
	Outbound    string   `json:"outbound"`
	Chain       []string `json:"chain"`
	ResolvedIPs []string `json:"resolved_ips"`
	DNSError    string   `json:"dns_error,omitempty"`
	ElapsedMs   int64    `json:"elapsed_ms"`
}

// Handler 定义 IPC 控制面消费侧接口，使传输层与 Helper 业务实现解耦。
type Handler interface {
	Health(ctx context.Context) (HealthResponse, error)
	Status(ctx context.Context) (StatusResponse, error)
	StartCore(ctx context.Context, req StartRequest) error
	StopCore(ctx context.Context) error
	ReloadCore(ctx context.Context, req StartRequest) error
	ValidateCore(ctx context.Context, req ValidateRequest) error
	SetMode(ctx context.Context, req ModeRequest) error
	Policies(ctx context.Context) ([]PolicyGroup, error)
	SelectOutbound(ctx context.Context, req SelectRequest) error
	URLTest(ctx context.Context, req URLTestRequest) (URLTestResponse, error)
	Activity(ctx context.Context) (ActivityResponse, error)
	MatchRoute(ctx context.Context, req RouteMatchRequest) (RouteMatchResponse, error)
	MITMStatus(ctx context.Context) (MITMStatusResponse, error)
	SetMITMEnabled(ctx context.Context, req MITMToggleRequest) error
	SetMITMPaused(ctx context.Context, req MITMToggleRequest) error
	AddMITMScope(ctx context.Context, scope mitm.Scope) error
	RemoveMITMScope(ctx context.Context, req MITMRemoveScopeRequest) error
	MITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error)
	ClearMITMCaptures(ctx context.Context) error
	MITMCaptureDetail(ctx context.Context, req MITMCaptureDetailRequest) (mitm.Entry, error)
	MITMExportEntries(ctx context.Context, filter mitm.CaptureFilter) ([]mitm.Entry, error)
	UpsertMITMRewrite(ctx context.Context, rule mitm.RewriteRule) error
	RemoveMITMRewrite(ctx context.Context, req MITMRemoveRewriteRequest) error
	SyncMITMState(ctx context.Context, req MITMSyncStateRequest) error
}
