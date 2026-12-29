package agent

import (
	"context"

	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/rule"
)

// StatusSnapshot 聚合外部 Agent 检查 Kite 运行状态、代理端口与局域网接入地址所需的核心字段。
type StatusSnapshot struct {
	Version            string   `json:"version"`
	Running            bool     `json:"running"`
	HelperInstalled    bool     `json:"helperInstalled"`
	HelperRunning      bool     `json:"helperRunning"`
	Mode               string   `json:"mode"`
	TUNEnabled         bool     `json:"tunEnabled"`
	SystemProxyEnabled bool     `json:"systemProxyEnabled"`
	AllowLAN           bool     `json:"allowLan"`
	MixedPort          int      `json:"mixedPort"`
	LANIPs             []string `json:"lanIps,omitempty"`
	VPNCompat          bool     `json:"vpnCompat"`
	ActiveProfileName  string   `json:"activeProfileName,omitempty"`
}

// MITMSnapshot 描述 MITM 引擎状态、Root CA 信任情况、范围规则与 HTTP 重写列表。
type MITMSnapshot struct {
	Enabled       bool                `json:"enabled"`
	Paused        bool                `json:"paused"`
	CoreRunning   bool                `json:"coreRunning"`
	SkipMediaBody bool                `json:"skipMediaBody"`
	CACertPath    string              `json:"caCertPath"`
	CAFingerprint string              `json:"caFingerprint"`
	CATrusted     bool                `json:"caTrusted"`
	Scopes        []mitm.Scope        `json:"scopes"`
	DerivedScopes []mitm.Scope        `json:"derivedScopes"`
	Groups        []mitm.Group        `json:"groups"`
	Rewrites      []mitm.RewriteRule  `json:"rewrites"`
	CaptureCount  int                 `json:"captureCount"`
	Onboarding    mitm.OnboardingInfo `json:"onboarding"`
}

// PolicyGroupInfo 描述策略组当前选路节点与节点列表。
type PolicyGroupInfo struct {
	Tag       string            `json:"tag"`
	Type      string            `json:"type"`
	Now       string            `json:"now"`
	All       []string          `json:"all"`
	Latencies map[string]uint16 `json:"latencies,omitempty"`
}

// RouteDiagResult 描述一次实时路由匹配与 DNS 解析结果。
type RouteDiagResult struct {
	Target      string   `json:"target"`
	Host        string   `json:"host"`
	Port        uint16   `json:"port"`
	Network     string   `json:"network"`
	Mode        string   `json:"mode"`
	MatchedRule string   `json:"matchedRule"`
	Action      string   `json:"action"`
	Outbound    string   `json:"outbound"`
	Chain       []string `json:"chain"`
	ResolvedIPs []string `json:"resolvedIps"`
	DNSError    string   `json:"dnsError,omitempty"`
	ElapsedMs   int64    `json:"elapsedMs"`
}

// ActivitySummary 描述当前代理实时速率、活跃连接数与聚合流量统计。
type ActivitySummary struct {
	Running           bool  `json:"running"`
	UploadRate        int64 `json:"uploadRate"`
	DownloadRate      int64 `json:"downloadRate"`
	TotalUpload       int64 `json:"totalUpload"`
	TotalDownload     int64 `json:"totalDownload"`
	ActiveConnections int   `json:"activeConnections"`
}

// Backend 在消费侧定义 MCP 工具调用所需的全部 Kite 核心操作契约，与具体 GUI/IPC 实现解耦。
type Backend interface {
	Version() string
	Status(ctx context.Context) (StatusSnapshot, error)
	SetCoreRunning(ctx context.Context, running bool) (StatusSnapshot, error)
	SetMode(ctx context.Context, mode string) (StatusSnapshot, error)
	SetAllowLAN(ctx context.Context, enabled bool) (StatusSnapshot, error)
	Activity(ctx context.Context) (ActivitySummary, error)

	PolicyGroups(ctx context.Context) ([]PolicyGroupInfo, error)
	SelectOutbound(ctx context.Context, group, outbound string) error
	TestGroupLatency(ctx context.Context, group string) (map[string]uint16, error)

	RuleConfig(ctx context.Context) (rule.Config, error)
	UpdateRuleConfig(ctx context.Context, cfg rule.Config) (rule.Config, error)
	MatchRoute(ctx context.Context, target string, port uint16, network string) (RouteDiagResult, error)

	MITMStatus(ctx context.Context) (MITMSnapshot, error)
	SetMITMEnabled(ctx context.Context, enabled bool) (MITMSnapshot, error)
	SetMITMPaused(ctx context.Context, paused bool) (MITMSnapshot, error)
	SetMITMSkipMediaBody(ctx context.Context, skip bool) (MITMSnapshot, error)
	ClearMITMCaptures(ctx context.Context) error
	ListMITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error)
	GetMITMCaptureDetail(ctx context.Context, id string) (mitm.Entry, error)
	ExportMITMCURL(ctx context.Context, id string) (string, error)
	ExportMITMHAR(ctx context.Context, filter mitm.CaptureFilter) (string, error)

	AddMITMScope(ctx context.Context, scope mitm.Scope) (MITMSnapshot, error)
	RemoveMITMScope(ctx context.Context, id string) (MITMSnapshot, error)
	AddMITMGroup(ctx context.Context, g mitm.Group) (MITMSnapshot, error)
	UpdateMITMGroup(ctx context.Context, g mitm.Group) (MITMSnapshot, error)
	RemoveMITMGroup(ctx context.Context, id string) (MITMSnapshot, error)
	ToggleMITMGroup(ctx context.Context, id string, enabled bool) (MITMSnapshot, error)
	AddMITMRewrite(ctx context.Context, r mitm.RewriteRule) (MITMSnapshot, error)
	UpdateMITMRewrite(ctx context.Context, r mitm.RewriteRule) (MITMSnapshot, error)
	RemoveMITMRewrite(ctx context.Context, id string) (MITMSnapshot, error)
	ToggleMITMRewrite(ctx context.Context, id string, enabled bool) (MITMSnapshot, error)

	StartMITMOnboarding(ctx context.Context) (mitm.OnboardingInfo, error)
	StopMITMOnboarding(ctx context.Context) error

	ListAndroidMITMDevices(ctx context.Context) ([]mitm.AndroidDevice, error)
	SetupAndroidMITM(ctx context.Context, opts mitm.AndroidSetupOptions) (mitm.AndroidSetupResult, error)
	CleanupAndroidMITM(ctx context.Context, serial string) error
	PatchAndroidMITMAPK(ctx context.Context, opts mitm.AndroidPatchAPKOptions) (mitm.AndroidPatchAPKResult, error)
}
