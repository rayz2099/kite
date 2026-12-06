package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/rule"
	"github.com/rayz2099/kite/internal/ruleset"
	"github.com/rayz2099/kite/internal/subscription"
)

type stubRuleSetFetcher struct {
	mu          sync.Mutex
	proxyCalls  []string
	payloads    map[string][]byte
	defaultBody []byte
}

func (f *stubRuleSetFetcher) FetchWithProxy(_ context.Context, rawURL, proxyURL string) ([]byte, error) {
	f.mu.Lock()
	f.proxyCalls = append(f.proxyCalls, proxyURL)
	body, ok := f.payloads[rawURL]
	if !ok {
		body = f.defaultBody
	}
	f.mu.Unlock()
	return body, nil
}

func (f *stubRuleSetFetcher) recordedProxies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.proxyCalls))
	copy(out, f.proxyCalls)
	return out
}

func TestRuleAndDNSConfigReloadsWhenActiveUsesKiteRules(t *testing.T) {
	t.Parallel()

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	t.Cleanup(subSrv.Close)

	h := newTestHarness(t, subscription.NewFetcher(subSrv.Client()))
	ctx := context.Background()

	item, err := h.svc.AddSubscription(ctx, "airport", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if !item.UseKiteRules {
		t.Fatalf("expected clash subscription UseKiteRules=true")
	}

	if _, err := h.svc.ApplySubscription(ctx, item.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}

	// UpdateRuleConfig 应持久化并触发运行中 Core 的热重载。
	ruleCfg, err := h.svc.GetRuleConfig(ctx)
	if err != nil {
		t.Fatalf("GetRuleConfig: %v", err)
	}
	ruleCfg.Presets.AdBlock = true
	ruleCfg.CustomRules = []rule.CustomRule{
		{
			Enabled:   true,
			MatchType: rule.MatchDomainSuffix,
			Value:     "internal.example.com",
			Action:    rule.ActionDirect,
		},
	}

	savedRule, err := h.svc.UpdateRuleConfig(ctx, ruleCfg)
	if err != nil {
		t.Fatalf("UpdateRuleConfig: %v", err)
	}
	if !savedRule.Presets.AdBlock || len(savedRule.CustomRules) != 1 || savedRule.CustomRules[0].ID == "" {
		t.Fatalf("unexpected savedRule: %+v", savedRule)
	}

	h.handler.mu.Lock()
	reloadsAfterRule := h.handler.reloadCalls
	lastAfterRule := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	if reloadsAfterRule != 1 {
		t.Fatalf("reloadCalls after UpdateRuleConfig = %d, want 1", reloadsAfterRule)
	}
	if !strings.Contains(string(lastAfterRule), "internal.example.com") {
		t.Fatalf("expected reloaded config to contain custom rule domain")
	}

	// UpdateDNSConfig 应持久化并触发运行中 Core 的热重载。
	dnsCfg, err := h.svc.GetDNSConfig(ctx)
	if err != nil {
		t.Fatalf("GetDNSConfig: %v", err)
	}
	dnsCfg.Hosts = []dns.HostEntry{{Domain: "api.local", IP: "10.0.0.5"}}
	savedDNS, err := h.svc.UpdateDNSConfig(ctx, dnsCfg)
	if err != nil {
		t.Fatalf("UpdateDNSConfig: %v", err)
	}
	if len(savedDNS.Hosts) != 1 || savedDNS.Hosts[0].IP != "10.0.0.5" {
		t.Fatalf("unexpected savedDNS: %+v", savedDNS)
	}

	h.handler.mu.Lock()
	reloadsAfterDNS := h.handler.reloadCalls
	lastAfterDNS := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	if reloadsAfterDNS != 2 {
		t.Fatalf("reloadCalls after UpdateDNSConfig = %d, want 2", reloadsAfterDNS)
	}
	if !strings.Contains(string(lastAfterDNS), "10.0.0.5") {
		t.Fatalf("expected reloaded config to contain custom hosts IP")
	}

	// ResetRuleConfig 与 ResetDNSConfig 均应恢复默认配置并触发热重载。
	resetRule, err := h.svc.ResetRuleConfig(ctx)
	if err != nil {
		t.Fatalf("ResetRuleConfig: %v", err)
	}
	if resetRule.Presets.AdBlock || len(resetRule.CustomRules) != 0 {
		t.Fatalf("unexpected resetRule: %+v", resetRule)
	}
	resetDNS, err := h.svc.ResetDNSConfig(ctx)
	if err != nil {
		t.Fatalf("ResetDNSConfig: %v", err)
	}
	if len(resetDNS.Hosts) != 0 || resetDNS.DirectServer != dns.DefaultDirectServer {
		t.Fatalf("unexpected resetDNS: %+v", resetDNS)
	}
}

func TestNativeSubscriptionKiteRulesToggleAndNoOpReload(t *testing.T) {
	t.Parallel()

	nativeJSON := `{
		"dns": {"final": "native-dns", "servers": [{"tag": "native-dns", "type": "local"}]},
		"inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}],
		"outbounds": [
			{"type": "direct", "tag": "native-direct"},
			{"type": "shadowsocks", "tag": "HK-1", "server": "hk.example.com", "server_port": 8388, "method": "aes-256-gcm", "password": "pw"}
		],
		"route": {"final": "native-direct", "rules": []}
	}`

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(nativeJSON))
	}))
	t.Cleanup(subSrv.Close)

	h := newTestHarness(t, subscription.NewFetcher(subSrv.Client()))
	ctx := context.Background()

	item, err := h.svc.AddSubscription(ctx, "native-sb", subSrv.URL, "sing-box", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if item.UseKiteRules {
		t.Fatalf("expected native sing-box subscription to default UseKiteRules=false")
	}

	if _, err := h.svc.ApplySubscription(ctx, item.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}

	// Native 订阅未开启 Kite 规则时，更新 RuleConfig 不应触发 Core 重载。
	cfg := rule.DefaultConfig()
	cfg.Presets.AdBlock = true
	if _, err := h.svc.UpdateRuleConfig(ctx, cfg); err != nil {
		t.Fatalf("UpdateRuleConfig: %v", err)
	}
	h.handler.mu.Lock()
	reloadsBeforeToggle := h.handler.reloadCalls
	h.handler.mu.Unlock()
	if reloadsBeforeToggle != 0 {
		t.Fatalf("expected 0 reloads while native subscription has UseKiteRules=false, got %d", reloadsBeforeToggle)
	}

	// 启用 Kite 规则接管后应立即热重载并注入 Kite DNS / Route / 必需出站。
	updatedItem, err := h.svc.SetSubscriptionKiteRules(ctx, item.ID, true)
	if err != nil {
		t.Fatalf("SetSubscriptionKiteRules: %v", err)
	}
	if !updatedItem.UseKiteRules {
		t.Fatalf("expected updatedItem.UseKiteRules=true")
	}

	h.handler.mu.Lock()
	reloadsAfterToggle := h.handler.reloadCalls
	lastCfg := append([]byte(nil), h.handler.lastConfig...)
	h.handler.mu.Unlock()
	if reloadsAfterToggle != 1 {
		t.Fatalf("reloadCalls after SetSubscriptionKiteRules(true) = %d, want 1", reloadsAfterToggle)
	}

	var doc map[string]any
	if err := json.Unmarshal(lastCfg, &doc); err != nil {
		t.Fatalf("unmarshal reloaded config: %v", err)
	}
	dnsObj, _ := doc["dns"].(map[string]any)
	if dnsObj["final"] != dns.ServerTagRemote {
		t.Fatalf("dns.final = %v, want %q", dnsObj["final"], dns.ServerTagRemote)
	}
	routeObj, _ := doc["route"].(map[string]any)
	if routeObj["final"] != rule.OutboundProxy {
		t.Fatalf("route.final = %v, want %q", routeObj["final"], rule.OutboundProxy)
	}
}

func TestRuleSetRPCsAndSyncProxySelection(t *testing.T) {
	t.Parallel()

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	t.Cleanup(subSrv.Close)

	h := newTestHarness(t, subscription.NewFetcher(subSrv.Client()))
	stubFetcher := &stubRuleSetFetcher{defaultBody: []byte("stub-srs-content")}
	rsMgr, err := ruleset.NewManager(h.store.DataDir(), stubFetcher, nil)
	if err != nil {
		t.Fatalf("ruleset.NewManager: %v", err)
	}
	h.svc.ruleSetMgr = rsMgr

	ctx := context.Background()

	// AddCustomRuleSet / DeleteCustomRuleSet 正常工作。
	stateAfterAdd, err := h.svc.AddCustomRuleSet(ctx, ruleset.CustomRuleSet{
		Tag:        "my-custom",
		Name:       "My Custom",
		SourceKind: ruleset.SourceKindURL,
		Source:     "https://example.com/custom.srs",
		Format:     ruleset.FormatBinary,
		Action:     ruleset.ActionProxy,
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("AddCustomRuleSet: %v", err)
	}
	if len(stateAfterAdd.Config.Custom) != 1 {
		t.Fatalf("expected 1 custom ruleset, got %d", len(stateAfterAdd.Config.Custom))
	}

	// Core 未运行时即使 UseProxy=true，SyncRuleSets 也必须走直连（proxyURL=""）。
	rsCfg := stateAfterAdd.Config
	rsCfg.UseProxy = true
	if _, err := h.svc.UpdateRuleSetConfig(ctx, rsCfg); err != nil {
		t.Fatalf("UpdateRuleSetConfig: %v", err)
	}

	summaryDirect, err := h.svc.SyncRuleSets(ctx)
	if err != nil {
		t.Fatalf("SyncRuleSets (stopped core): %v", err)
	}
	if summaryDirect.Result.Succeeded == 0 || summaryDirect.Result.Failed != 0 {
		t.Fatalf("unexpected sync result: %+v", summaryDirect.Result)
	}
	for _, p := range stubFetcher.recordedProxies() {
		if p != "" {
			t.Fatalf("expected direct fetch when core stopped, got proxy=%q", p)
		}
	}

	// 启动 Core 后再次 SyncRuleSets，UseProxy=true 应使用本地代理地址并触发 Core 热重载。
	item, err := h.svc.AddSubscription(ctx, "airport", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, item.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}

	prevCalls := len(stubFetcher.recordedProxies())
	summaryProxy, err := h.svc.SyncRuleSets(ctx)
	if err != nil {
		t.Fatalf("SyncRuleSets (running core): %v", err)
	}
	if summaryProxy.Result.Succeeded == 0 {
		t.Fatalf("expected succeeded > 0")
	}
	allProxies := stubFetcher.recordedProxies()
	for _, p := range allProxies[prevCalls:] {
		if !strings.HasPrefix(p, "http://127.0.0.1:") {
			t.Fatalf("expected local proxy URL when UseProxy=true & core running, got %q", p)
		}
	}

	h.handler.mu.Lock()
	reloads := h.handler.reloadCalls
	h.handler.mu.Unlock()
	if reloads != 1 {
		t.Fatalf("expected 1 core reload after SyncRuleSets, got %d", reloads)
	}

	// DeleteCustomRuleSet 清理自定义规则集。
	stateAfterDel, err := h.svc.DeleteCustomRuleSet(ctx, "my-custom")
	if err != nil {
		t.Fatalf("DeleteCustomRuleSet: %v", err)
	}
	if len(stateAfterDel.Config.Custom) != 0 {
		t.Fatalf("expected 0 custom rulesets after delete, got %d", len(stateAfterDel.Config.Custom))
	}

	// StartRuleSetScheduler 在 ctx 取消后应干净退出。
	schedCtx, cancelSched := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.svc.StartRuleSetScheduler(schedCtx)
		close(done)
	}()
	cancelSched()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("StartRuleSetScheduler did not exit after context cancellation")
	}
}
