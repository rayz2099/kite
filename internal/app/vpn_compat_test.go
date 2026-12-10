package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/rayz2099/kite/internal/subscription"
)

func TestVPNCompatSettingsPersistNormalizeAndReloadCore(t *testing.T) {
	t.Parallel()

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	t.Cleanup(subSrv.Close)

	h := newTestHarness(t, subscription.NewFetcher(subSrv.Client()))
	ctx := context.Background()

	initial, err := h.svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if !initial.VPNCompat {
		t.Fatalf("expected default VPNCompat=true for zero-friction VPN compatibility")
	}

	item, err := h.svc.AddSubscription(ctx, "airport", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, item.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}
	if _, err := h.svc.SetTUNEnabled(ctx, true); err != nil {
		t.Fatalf("SetTUNEnabled: %v", err)
	}

	// 验证裸 IP 自动补全 /32、域名规范化，并触发运行中 Core 热重载。
	h.handler.mu.Lock()
	reloadsBefore := h.handler.reloadCalls
	h.handler.mu.Unlock()

	updated, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{
		VPNExcludeCIDRs:    &[]string{"10.252.2.2", "192.168.50.0/24"},
		VPNInternalDomains: &[]string{"*.oa.corp", "INTERNAL.DEV"},
		VPNBypassProcesses: &[]string{"SdpServ.exe"},
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if !slices.Equal(updated.VPNExcludeCIDRs, []string{"10.252.2.2/32", "192.168.50.0/24"}) {
		t.Fatalf("VPNExcludeCIDRs = %v, want normalized CIDRs", updated.VPNExcludeCIDRs)
	}
	if !slices.Equal(updated.VPNInternalDomains, []string{"oa.corp", "internal.dev"}) {
		t.Fatalf("VPNInternalDomains = %v, want normalized domains", updated.VPNInternalDomains)
	}

	h.handler.mu.Lock()
	reloadsAfter := h.handler.reloadCalls
	lastCfg := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	if reloadsAfter <= reloadsBefore {
		t.Fatalf("expected UpdateSettings with VPN compat changes to trigger Core reload (before=%d, after=%d)", reloadsBefore, reloadsAfter)
	}

	// 非法 CIDR 应直接返回错误而不是静默忽略。
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{
		VPNExcludeCIDRs: &[]string{"not-an-ip"},
	}); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}

	var runtimeDoc map[string]any
	if err := json.Unmarshal(lastCfg, &runtimeDoc); err != nil {
		t.Fatalf("unmarshal last runtime config: %v", err)
	}
	inbounds := runtimeDoc["inbounds"].([]any)
	var tunExclude []string
	for _, raw := range inbounds {
		m := raw.(map[string]any)
		if m["type"] == "tun" {
			for _, v := range m["route_exclude_address"].([]any) {
				tunExclude = append(tunExclude, v.(string))
			}
		}
	}
	for _, want := range []string{"10.0.0.0/8", "10.252.2.2/32"} {
		if !slices.Contains(tunExclude, want) {
			t.Fatalf("runtime tun route_exclude_address missing %s: %v", want, tunExclude)
		}
	}
}
