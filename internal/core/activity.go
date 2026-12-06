package core

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashapi"
	"github.com/sagernet/sing-box/experimental/clashapi/trafficontrol"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/service"
)

const (
	maxActivityConnections = 100
	maxRecentConnections   = 50
	recentConnectionWindow = 5 * time.Minute
	maxActivityBuckets     = 10
	unknownClientLabel     = "Other"
	unknownDomainLabel     = "Unknown"
	defaultPolicyLabel     = "DIRECT"
	finalRuleLabel         = "final"
)

// TrafficBucket 描述按进程、域名或策略聚合后的流量统计桶。
type TrafficBucket struct {
	Name        string `json:"name"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Total       int64  `json:"total"`
	Connections int    `json:"connections"`
}

// ConnectionSummary 描述单条活跃连接的摘要信息，用于前端 Activity 视图展示。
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

// Activity 采样当前 Core 的实时流量速率、活跃连接与分维度聚合统计；Core 未运行时返回空快照。
func (m *Manager) Activity() ActivitySnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.instance == nil {
		return emptyActivitySnapshot(false)
	}

	clashSrv := service.FromContext[adapter.ClashServer](m.coreCtx)
	srv, ok := clashSrv.(*clashapi.Server)
	if !ok || srv == nil {
		return emptyActivitySnapshot(true)
	}

	tm := srv.TrafficManager()
	if tm == nil {
		return emptyActivitySnapshot(true)
	}

	totalUp, totalDown := tm.Total()
	now := time.Now()
	upRate, downRate := computeTrafficRates(
		m.lastSampleAt,
		m.lastSampleUp,
		m.lastSampleDown,
		now,
		totalUp,
		totalDown,
	)
	m.lastSampleAt = now
	m.lastSampleUp = totalUp
	m.lastSampleDown = totalDown

	active := tm.Connections()
	closed := tm.ClosedConnections()
	return buildActivitySnapshot(now, true, totalUp, totalDown, upRate, downRate, active, closed)
}

func emptyActivitySnapshot(running bool) ActivitySnapshot {
	return ActivitySnapshot{
		Running:           running,
		Connections:       []ConnectionSummary{},
		RecentConnections: []ConnectionSummary{},
		ByClient:          []TrafficBucket{},
		ByDomain:          []TrafficBucket{},
		ByPolicy:          []TrafficBucket{},
	}
}

func computeTrafficRates(
	prevAt time.Time,
	prevUp, prevDown int64,
	now time.Time,
	curUp, curDown int64,
) (int64, int64) {
	if prevAt.IsZero() {
		return 0, 0
	}
	elapsed := now.Sub(prevAt).Seconds()
	if elapsed <= 0 {
		return 0, 0
	}

	deltaUp := max(curUp-prevUp, 0)
	deltaDown := max(curDown-prevDown, 0)
	upRate := int64(float64(deltaUp) / elapsed)
	downRate := int64(float64(deltaDown) / elapsed)
	return upRate, downRate
}

func buildActivitySnapshot(
	now time.Time,
	running bool,
	totalUp, totalDown, upRate, downRate int64,
	active, closed []*trafficontrol.TrackerMetadata,
) ActivitySnapshot {
	snap := emptyActivitySnapshot(running)
	snap.UploadRate = upRate
	snap.DownloadRate = downRate
	snap.TotalUpload = totalUp
	snap.TotalDownload = totalDown

	clientAgg := make(map[string]*TrafficBucket)
	domainAgg := make(map[string]*TrafficBucket)
	policyAgg := make(map[string]*TrafficBucket)
	seen := make(map[uuid.UUID]struct{}, len(active)+min(len(closed), maxRecentConnections))

	activeList := make([]ConnectionSummary, 0, min(len(active), maxActivityConnections))
	for _, meta := range active {
		if meta == nil || isInternalTraffic(meta) {
			continue
		}
		seen[meta.ID] = struct{}{}

		summary := summarizeConnection(meta)
		activeList = append(activeList, summary)
		accumulateTraffic(&snap, clientAgg, domainAgg, policyAgg, meta, summary)
	}

	recentList := make([]ConnectionSummary, 0, min(len(closed), maxRecentConnections))
	for _, meta := range closed {
		if meta == nil || isInternalTraffic(meta) {
			continue
		}
		if _, dup := seen[meta.ID]; dup {
			continue
		}
		// 超过时间窗口的已关闭连接提前跳过，避免不必要的摘要分配与策略链克隆。
		if !now.IsZero() && !meta.CreatedAt.IsZero() && now.Sub(meta.CreatedAt) > recentConnectionWindow {
			continue
		}
		seen[meta.ID] = struct{}{}

		summary := summarizeConnection(meta)
		recentList = append(recentList, summary)
		accumulateTraffic(&snap, clientAgg, domainAgg, policyAgg, meta, summary)
	}

	slices.SortFunc(activeList, func(a, b ConnectionSummary) int {
		totA := a.Upload + a.Download
		totB := b.Upload + b.Download
		if totA != totB {
			return cmp.Compare(totB, totA)
		}
		return strings.Compare(b.Start, a.Start)
	})

	slices.SortFunc(recentList, func(a, b ConnectionSummary) int {
		if a.Start != b.Start {
			return strings.Compare(b.Start, a.Start)
		}
		return strings.Compare(a.ID, b.ID)
	})

	snap.ActiveConnections = len(activeList)
	if len(activeList) > maxActivityConnections {
		activeList = activeList[:maxActivityConnections]
	}
	if len(recentList) > maxRecentConnections {
		recentList = recentList[:maxRecentConnections]
	}
	snap.Connections = activeList
	snap.RecentConnections = recentList
	snap.ByClient = sortAndCapBuckets(clientAgg, maxActivityBuckets)
	snap.ByDomain = sortAndCapBuckets(domainAgg, maxActivityBuckets)
	snap.ByPolicy = sortAndCapBuckets(policyAgg, maxActivityBuckets)
	return snap
}

func isInternalTraffic(meta *trafficontrol.TrackerMetadata) bool {
	return strings.EqualFold(meta.OutboundType, C.TypeDNS)
}

func summarizeConnection(meta *trafficontrol.TrackerMetadata) ConnectionSummary {
	var up, down int64
	if meta.Upload != nil {
		up = meta.Upload.Load()
	}
	if meta.Download != nil {
		down = meta.Download.Load()
	}

	startStr := ""
	if !meta.CreatedAt.IsZero() {
		startStr = meta.CreatedAt.UTC().Format(time.RFC3339)
	}

	chain := slices.Clone(meta.Chain)
	if chain == nil {
		chain = []string{}
	}

	return ConnectionSummary{
		ID:       meta.ID.String(),
		Host:     extractHost(meta),
		Process:  extractProcessName(meta),
		Rule:     extractRuleLabel(meta),
		Outbound: extractOutboundLabel(meta),
		Chain:    chain,
		Network:  meta.Metadata.Network,
		Upload:   up,
		Download: down,
		Start:    startStr,
	}
}

func accumulateTraffic(
	snap *ActivitySnapshot,
	clientAgg, domainAgg, policyAgg map[string]*TrafficBucket,
	meta *trafficontrol.TrackerMetadata,
	summary ConnectionSummary,
) {
	total := summary.Upload + summary.Download
	if isDirectOutbound(meta) {
		snap.DirectBytes += total
	} else if !strings.EqualFold(meta.OutboundType, C.TypeBlock) {
		snap.ProxyBytes += total
	}

	clientName := cmp.Or(summary.Process, unknownClientLabel)
	domainName := cmp.Or(summary.Host, unknownDomainLabel)
	policyName := cmp.Or(summary.Outbound, defaultPolicyLabel)

	addBucket(clientAgg, clientName, summary.Upload, summary.Download)
	addBucket(domainAgg, domainName, summary.Upload, summary.Download)
	addBucket(policyAgg, policyName, summary.Upload, summary.Download)
}

func isDirectOutbound(meta *trafficontrol.TrackerMetadata) bool {
	return strings.EqualFold(meta.OutboundType, C.TypeDirect) ||
		strings.EqualFold(meta.Outbound, "direct")
}

func addBucket(agg map[string]*TrafficBucket, name string, up, down int64) {
	bucket, ok := agg[name]
	if !ok {
		bucket = &TrafficBucket{Name: name}
		agg[name] = bucket
	}
	bucket.Upload += up
	bucket.Download += down
	bucket.Total += up + down
	bucket.Connections++
}

func sortAndCapBuckets(agg map[string]*TrafficBucket, limit int) []TrafficBucket {
	out := make([]TrafficBucket, 0, len(agg))
	for _, b := range agg {
		out = append(out, *b)
	}
	slices.SortFunc(out, func(a, b TrafficBucket) int {
		if a.Total != b.Total {
			return cmp.Compare(b.Total, a.Total)
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func extractHost(meta *trafficontrol.TrackerMetadata) string {
	if meta.Metadata.Domain != "" {
		return meta.Metadata.Domain
	}
	if meta.Metadata.Destination.Fqdn != "" {
		return meta.Metadata.Destination.Fqdn
	}
	if meta.Metadata.Destination.Addr.IsValid() {
		return meta.Metadata.Destination.Addr.String()
	}
	return ""
}

func extractProcessName(meta *trafficontrol.TrackerMetadata) string {
	info := meta.Metadata.ProcessInfo
	if info == nil {
		return ""
	}
	if info.ProcessPath != "" {
		return filepath.Base(info.ProcessPath)
	}
	if info.AndroidPackageName != "" {
		return info.AndroidPackageName
	}
	return ""
}

func extractRuleLabel(meta *trafficontrol.TrackerMetadata) string {
	if meta.Rule != nil {
		return F.ToString(meta.Rule, " => ", meta.Rule.Action())
	}
	return finalRuleLabel
}

func extractOutboundLabel(meta *trafficontrol.TrackerMetadata) string {
	if meta.Outbound != "" {
		return meta.Outbound
	}
	if len(meta.Chain) > 0 {
		return meta.Chain[0]
	}
	return ""
}
