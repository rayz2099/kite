package core

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashapi/trafficontrol"
	M "github.com/sagernet/sing/common/metadata"
)

func TestManagerActivityStopped(t *testing.T) {
	t.Parallel()

	mgr := New(nil)
	snap := mgr.Activity()
	if snap.Running {
		t.Fatalf("Activity().Running = true, want false when stopped")
	}
	if snap.Connections == nil || len(snap.Connections) != 0 {
		t.Fatalf("Activity().Connections = %#v, want empty non-nil slice", snap.Connections)
	}
	if snap.RecentConnections == nil || len(snap.RecentConnections) != 0 {
		t.Fatalf("Activity().RecentConnections = %#v, want empty non-nil slice", snap.RecentConnections)
	}
	if snap.ByClient == nil || snap.ByDomain == nil || snap.ByPolicy == nil {
		t.Fatalf("Activity() buckets must be non-nil empty slices")
	}
}

func TestComputeTrafficRates(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	upRate, downRate := computeTrafficRates(time.Time{}, 0, 0, base, 1000, 2000)
	if upRate != 0 || downRate != 0 {
		t.Fatalf("first sample rates = (%d, %d), want (0, 0)", upRate, downRate)
	}

	next := base.Add(2 * time.Second)
	upRate, downRate = computeTrafficRates(base, 1000, 2000, next, 3000, 10000)
	if upRate != 1000 || downRate != 4000 {
		t.Fatalf("second sample rates = (%d, %d), want (1000, 4000)", upRate, downRate)
	}

	// Counter reset should clamp deltas to zero rather than negative rates.
	upRate, downRate = computeTrafficRates(next, 3000, 10000, next.Add(time.Second), 100, 200)
	if upRate != 0 || downRate != 0 {
		t.Fatalf("clamped rates = (%d, %d), want (0, 0)", upRate, downRate)
	}
}

func TestBuildActivitySnapshotAggregation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	newMeta := func(
		domain, procPath, outbound, outType, network string,
		up, down int64,
	) *trafficontrol.TrackerMetadata {
		id, err := uuid.NewV4()
		if err != nil {
			t.Fatalf("uuid.NewV4: %v", err)
		}
		u := new(atomic.Int64)
		u.Store(up)
		d := new(atomic.Int64)
		d.Store(down)
		var procInfo *adapter.ConnectionOwner
		if procPath != "" {
			procInfo = &adapter.ConnectionOwner{ProcessPath: procPath}
		}
		return &trafficontrol.TrackerMetadata{
			ID: id,
			Metadata: adapter.InboundContext{
				Network:     network,
				Domain:      domain,
				Destination: M.ParseSocksaddr("1.1.1.1:443"),
				ProcessInfo: procInfo,
			},
			CreatedAt:    now,
			Upload:       u,
			Download:     d,
			Chain:        []string{outbound, "Proxy"},
			Outbound:     outbound,
			OutboundType: outType,
		}
	}

	proxyConn := newMeta("github.com", "/Applications/Safari.app/Contents/MacOS/Safari", "HK-01", "shadowsocks", "tcp", 500, 2500)
	directConn := newMeta("cn.bing.com", "/usr/bin/curl", "direct", C.TypeDirect, "tcp", 100, 900)
	dnsConn := newMeta("dns.google", "/usr/sbin/mDNSResponder", "dns-out", C.TypeDNS, "udp", 50, 50)
	closedProxy := newMeta("github.com", "/Applications/Safari.app/Contents/MacOS/Safari", "HK-01", "shadowsocks", "tcp", 200, 800)

	snap := buildActivitySnapshot(
		now,
		true,
		800, 4200, 120, 640,
		[]*trafficontrol.TrackerMetadata{proxyConn, directConn, dnsConn},
		[]*trafficontrol.TrackerMetadata{closedProxy, proxyConn}, // proxyConn duplicated intentionally
	)

	if !snap.Running {
		t.Fatalf("Running = false, want true")
	}
	if snap.ActiveConnections != 2 {
		t.Fatalf("ActiveConnections = %d, want 2 (DNS filtered out)", snap.ActiveConnections)
	}
	if snap.ProxyBytes != 4000 {
		t.Fatalf("ProxyBytes = %d, want 4000", snap.ProxyBytes)
	}
	if snap.DirectBytes != 1000 {
		t.Fatalf("DirectBytes = %d, want 1000", snap.DirectBytes)
	}
	if len(snap.ByClient) != 2 || snap.ByClient[0].Name != "Safari" || snap.ByClient[0].Total != 4000 {
		t.Fatalf("ByClient = %#v, want Safari(4000) first", snap.ByClient)
	}
	if len(snap.ByDomain) != 2 || snap.ByDomain[0].Name != "github.com" || snap.ByDomain[0].Total != 4000 {
		t.Fatalf("ByDomain = %#v, want github.com(4000) first", snap.ByDomain)
	}
	if len(snap.ByPolicy) != 2 || snap.ByPolicy[0].Name != "HK-01" || snap.ByPolicy[0].Total != 4000 {
		t.Fatalf("ByPolicy = %#v, want HK-01(4000) first", snap.ByPolicy)
	}
	if len(snap.RecentConnections) != 1 || snap.RecentConnections[0].ID != closedProxy.ID.String() {
		t.Fatalf("RecentConnections = %#v, want single deduplicated closedProxy", snap.RecentConnections)
	}
}

func TestBuildActivitySnapshotRecentConnectionsOrderAndCap(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 10, 10, 0, 0, time.UTC)
	totalFresh := maxRecentConnections + 15
	closed := make([]*trafficontrol.TrackerMetadata, 0, totalFresh+5)
	for i := range totalFresh {
		id, err := uuid.NewV4()
		if err != nil {
			t.Fatalf("uuid.NewV4: %v", err)
		}
		closed = append(closed, &trafficontrol.TrackerMetadata{
			ID: id,
			Metadata: adapter.InboundContext{
				Network:     "tcp",
				Domain:      "example.com",
				Destination: M.ParseSocksaddr("1.1.1.1:443"),
			},
			CreatedAt:    now.Add(-time.Duration(totalFresh-1-i) * time.Second),
			Outbound:     "HK-01",
			OutboundType: "shadowsocks",
		})
	}
	// 注入超出 5 分钟时间窗口的旧连接，确认在摘要分配前被直接跳过。
	staleID, _ := uuid.NewV4()
	closed = append(closed, &trafficontrol.TrackerMetadata{
		ID: staleID,
		Metadata: adapter.InboundContext{
			Network:     "tcp",
			Domain:      "stale.example.com",
			Destination: M.ParseSocksaddr("1.1.1.1:443"),
		},
		CreatedAt:    now.Add(-recentConnectionWindow - time.Second),
		Outbound:     "HK-01",
		OutboundType: "shadowsocks",
	})
	// 注入一条内部 DNS 流量与一条重复 ID，确保过滤与去重生效。
	dnsID, _ := uuid.NewV4()
	closed = append(closed, &trafficontrol.TrackerMetadata{
		ID:           dnsID,
		CreatedAt:    now,
		Outbound:     "dns-out",
		OutboundType: C.TypeDNS,
	})
	closed = append(closed, closed[totalFresh-1])

	snap := buildActivitySnapshot(now, true, 0, 0, 0, 0, nil, closed)
	if len(snap.RecentConnections) != maxRecentConnections {
		t.Fatalf("len(RecentConnections) = %d, want %d", len(snap.RecentConnections), maxRecentConnections)
	}
	wantNewest := now.UTC().Format(time.RFC3339)
	if snap.RecentConnections[0].Start != wantNewest {
		t.Fatalf("RecentConnections[0].Start = %q, want %q", snap.RecentConnections[0].Start, wantNewest)
	}
	for i, conn := range snap.RecentConnections {
		if conn.ID == staleID.String() {
			t.Fatalf("stale connection %s should be evicted outside %v window", staleID, recentConnectionWindow)
		}
		if i > 0 && snap.RecentConnections[i-1].Start < conn.Start {
			t.Fatalf("RecentConnections not sorted newest-first at index %d: %q < %q", i, snap.RecentConnections[i-1].Start, conn.Start)
		}
	}
}

func TestBuildActivitySnapshotWindowEvictionAndCaps(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	makeConn := func(i int, createdAt time.Time, bytes int64) *trafficontrol.TrackerMetadata {
		id, err := uuid.NewV4()
		if err != nil {
			t.Fatalf("uuid.NewV4: %v", err)
		}
		d := new(atomic.Int64)
		d.Store(bytes)
		return &trafficontrol.TrackerMetadata{
			ID: id,
			Metadata: adapter.InboundContext{
				Network:     "tcp",
				Domain:      fmt.Sprintf("host-%03d.example.com", i),
				Destination: M.ParseSocksaddr("1.1.1.1:443"),
				ProcessInfo: &adapter.ConnectionOwner{ProcessPath: fmt.Sprintf("/usr/bin/app-%03d", i)},
			},
			CreatedAt:    createdAt,
			Download:     d,
			Outbound:     fmt.Sprintf("node-%03d", i),
			OutboundType: "shadowsocks",
		}
	}

	active := make([]*trafficontrol.TrackerMetadata, 0, maxActivityConnections+12)
	for i := range maxActivityConnections + 12 {
		active = append(active, makeConn(i, now.Add(-time.Duration(i)*time.Second), int64(1000+i)))
	}

	closed := []*trafficontrol.TrackerMetadata{
		makeConn(900, now.Add(-recentConnectionWindow), 500),              // 刚好在 5 分钟边界内，保留
		makeConn(901, now.Add(-recentConnectionWindow-time.Second), 9999), // 超过 5 分钟窗口，丢弃
	}

	snap := buildActivitySnapshot(now, true, 0, 0, 0, 0, active, closed)
	if snap.ActiveConnections != maxActivityConnections+12 {
		t.Fatalf("ActiveConnections = %d, want exact total %d", snap.ActiveConnections, maxActivityConnections+12)
	}
	if len(snap.Connections) != maxActivityConnections {
		t.Fatalf("len(Connections) = %d, want capped %d", len(snap.Connections), maxActivityConnections)
	}
	if len(snap.RecentConnections) != 1 || snap.RecentConnections[0].Host != "host-900.example.com" {
		t.Fatalf("RecentConnections = %#v, want only boundary connection host-900.example.com", snap.RecentConnections)
	}
	if len(snap.ByClient) != maxActivityBuckets {
		t.Fatalf("len(ByClient) = %d, want %d", len(snap.ByClient), maxActivityBuckets)
	}
	if len(snap.ByDomain) != maxActivityBuckets {
		t.Fatalf("len(ByDomain) = %d, want %d", len(snap.ByDomain), maxActivityBuckets)
	}
	if len(snap.ByPolicy) != maxActivityBuckets {
		t.Fatalf("len(ByPolicy) = %d, want %d", len(snap.ByPolicy), maxActivityBuckets)
	}
}
