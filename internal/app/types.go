package app

import "github.com/rayz2099/kite/internal/ruleset"

// CoreStatus 描述 Core 与特权 Helper 的聚合运行态，供前端与原生托盘同步展示。
type CoreStatus struct {
	Running            bool   `json:"running"`
	TUNEnabled         bool   `json:"tunEnabled"`
	SystemProxyEnabled bool   `json:"systemProxyEnabled"`
	Mode               string `json:"mode"`
	HelperInstalled    bool   `json:"helperInstalled"`
	HelperRunning      bool   `json:"helperRunning"`
	ActiveProfileID    string `json:"activeProfileId,omitempty"`
	ActiveProfileName  string `json:"activeProfileName,omitempty"`
	LastError          string `json:"lastError,omitempty"`
}

// PolicyGroup 描述单个策略组的选路状态与节点延迟，与前端 PolicyGroup 契约对齐。
type PolicyGroup struct {
	Tag       string            `json:"tag"`
	Type      string            `json:"type"`
	Now       string            `json:"now"`
	All       []string          `json:"all"`
	Latencies map[string]uint16 `json:"latencies,omitempty"`
}

// SubscriptionItem 描述订阅源在界面中的完整视图，聚合持久化元数据与 Draft/Applied 状态。
type SubscriptionItem struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	SourceKind     string `json:"sourceKind"`
	Format         string `json:"format"`
	UseProxy       bool   `json:"useProxy"`
	UseKiteRules   bool   `json:"useKiteRules"`
	ExcludePattern string `json:"excludePattern,omitempty"`
	NodeCount      int    `json:"nodeCount"`
	UploadBytes    int64  `json:"uploadBytes"`
	DownloadBytes  int64  `json:"downloadBytes"`
	TotalBytes     int64  `json:"totalBytes"`
	ExpireUnix     int64  `json:"expireUnix"`
	UpdatedAt      string `json:"updatedAt"`
	Applied        bool   `json:"applied"`
	HasDraft       bool   `json:"hasDraft"`
	LastError      string `json:"lastError,omitempty"`
}

// AppState 聚合客户端首屏与全局刷新所需的全部状态快照。
type AppState struct {
	Version            string             `json:"version"`
	HelperVersion      string             `json:"helperVersion"`
	HelperNeedsUpdate  bool               `json:"helperNeedsUpdate"`
	SystemProxyEnabled bool               `json:"systemProxyEnabled"`
	Core               CoreStatus         `json:"core"`
	Groups             []PolicyGroup      `json:"groups"`
	Subscriptions      []SubscriptionItem `json:"subscriptions"`
	LatestUpdate       *UpdateInfo        `json:"latestUpdate,omitempty"`
}

// Settings 描述客户端持久化偏好、开机自启与日志路径信息，供设置页展示与编辑。
type Settings struct {
	Theme              string `json:"theme"`
	Language           string `json:"language"`
	LaunchAtLogin      bool   `json:"launchAtLogin"`
	AutoStartProxy     bool   `json:"autoStartProxy"`
	ShowTraySpeed      bool   `json:"showTraySpeed"`
	TUNEnabled          bool     `json:"tunEnabled"`
	SystemProxyEnabled  bool     `json:"systemProxyEnabled"`
	AllowLAN            bool     `json:"allowLan"`
	MixedPort           int      `json:"mixedPort"`
	LANIPs              []string `json:"lanIps,omitempty"`
	Mode                string   `json:"mode"`
	LogLevel            string   `json:"logLevel"`
	LogDir              string   `json:"logDir"`
	HelperLogPath       string   `json:"helperLogPath"`
	Version             string   `json:"version"`
	AutoCheckUpdate     bool     `json:"autoCheckUpdate"`
	UpdateIntervalHours int      `json:"updateIntervalHours"`
	VPNCompat           bool     `json:"vpnCompat"`
	VPNExcludeCIDRs     []string `json:"vpnExcludeCidrs"`
	VPNInternalDomains  []string `json:"vpnInternalDomains"`
	VPNBypassProcesses  []string `json:"vpnBypassProcesses"`
	PreferIPv6          bool     `json:"preferIpv6"`
}

// UpdateSettingsRequest 描述设置页的增量更新请求，仅非空指针字段会覆盖对应持久化设置。
type UpdateSettingsRequest struct {
	Theme              *string `json:"theme,omitempty"`
	Language           *string `json:"language,omitempty"`
	LaunchAtLogin      *bool   `json:"launchAtLogin,omitempty"`
	AutoStartProxy     *bool   `json:"autoStartProxy,omitempty"`
	ShowTraySpeed      *bool   `json:"showTraySpeed,omitempty"`
	TUNEnabled         *bool   `json:"tunEnabled,omitempty"`
	SystemProxyEnabled *bool   `json:"systemProxyEnabled,omitempty"`
	AllowLAN           *bool   `json:"allowLan,omitempty"`
	MixedPort          *int    `json:"mixedPort,omitempty"`
	Mode                *string `json:"mode,omitempty"`
	LogLevel            *string `json:"logLevel,omitempty"`
	AutoCheckUpdate     *bool     `json:"autoCheckUpdate,omitempty"`
	UpdateIntervalHours *int      `json:"updateIntervalHours,omitempty"`
	VPNCompat           *bool     `json:"vpnCompat,omitempty"`
	VPNExcludeCIDRs     *[]string `json:"vpnExcludeCidrs,omitempty"`
	VPNInternalDomains  *[]string `json:"vpnInternalDomains,omitempty"`
	VPNBypassProcesses  *[]string `json:"vpnBypassProcesses,omitempty"`
	PreferIPv6          *bool     `json:"preferIpv6,omitempty"`
}

// TrafficBucket 描述按进程、域名或策略聚合后的流量统计桶。
type TrafficBucket struct {
	Name        string `json:"name"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Total       int64  `json:"total"`
	Connections int    `json:"connections"`
}

// ConnectionSummary 描述单条活跃连接的摘要信息，供前端 Activity 视图展示。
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

// ActivitySnapshot 聚合当前运行态实时速率、累计流量、活跃连接与多维度聚合排行。
type ActivitySnapshot struct {
	Running           bool                `json:"running"`
	UploadRate        int64               `json:"uploadRate"`
	DownloadRate      int64               `json:"downloadRate"`
	TotalUpload       int64               `json:"totalUpload"`
	TotalDownload     int64               `json:"totalDownload"`
	DirectBytes       int64               `json:"directBytes"`
	ProxyBytes        int64               `json:"proxyBytes"`
	ActiveConnections int                 `json:"activeConnections"`
	Connections       []ConnectionSummary `json:"connections"`
	RecentConnections []ConnectionSummary `json:"recentConnections"`
	ByClient          []TrafficBucket     `json:"byClient"`
	ByDomain          []TrafficBucket     `json:"byDomain"`
	ByPolicy          []TrafficBucket     `json:"byPolicy"`
}

// RouteMatchResult 描述单次实时路由匹配与 DNS 解析诊断结果，供前端诊断视图展示。
type RouteMatchResult struct {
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

// UpdateInfo 描述 GitHub Release 最新版本检查结果，供设置页展示升级提示与一键安装。
type UpdateInfo struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	ReleaseURL     string `json:"releaseUrl"`
	PublishedAt    string `json:"publishedAt,omitempty"`
	Notes          string `json:"notes,omitempty"`
	AssetName      string `json:"assetName"`
	AssetURL       string `json:"assetUrl"`
	AssetSize      int64  `json:"assetSize"`
	ChecksumURL    string `json:"checksumUrl"`
}

// RuleSetState 聚合规则集同步配置与各条规则集的本地缓存状态，供前端规则集管理页展示。
type RuleSetState struct {
	Config ruleset.Config       `json:"config"`
	Items  []ruleset.ItemStatus `json:"items"`
}

// RuleSetSyncSummary 汇总手动触发规则集同步的逐项结果与同步后最新状态。
type RuleSetSyncSummary struct {
	Result ruleset.SyncResult `json:"result"`
	State  RuleSetState       `json:"state"`
}
