package core

import (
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
}
