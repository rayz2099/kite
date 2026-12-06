package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

type sysProxyCall struct {
	enabled bool
	host    string
	port    int
}

type fakeSystemProxyController struct {
	mu    sync.Mutex
	calls []sysProxyCall
	err   error
}

func (f *fakeSystemProxyController) Apply(_ context.Context, enabled bool, host string, port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, sysProxyCall{
		enabled: enabled,
		host:    host,
		port:    port,
	})
	return f.err
}

func (f *fakeSystemProxyController) snapshot() []sysProxyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sysProxyCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func TestSystemProxyLifecycleWiring(t *testing.T) {
	t.Parallel()

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	defer subSrv.Close()

	fetcher := subscription.NewFetcher(subSrv.Client())
	h := newTestHarness(t, fetcher)
	fakeProxy := &fakeSystemProxyController{}
	h.svc.platform = "linux"
	h.svc.sysProxy = fakeProxy

	ctx := context.Background()
	sub, err := h.svc.AddSubscription(ctx, "LinuxSub", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}

	// 系统代理关闭时，ApplySubscription 与 StopCore 均不应改动桌面系统代理。
	if _, err := h.svc.ApplySubscription(ctx, sub.ID); err != nil {
		t.Fatalf("ApplySubscription: %v", err)
	}
	if calls := fakeProxy.snapshot(); len(calls) != 0 {
		t.Fatalf("expected no sysproxy calls when disabled, got %+v", calls)
	}

	// 运行中开启系统代理：Helper 收到的配置必须强制 set_system_proxy=false，且 GUI 控制器收到 enabled=true。
	if _, err := h.svc.SetSystemProxyEnabled(ctx, true); err != nil {
		t.Fatalf("SetSystemProxyEnabled(true): %v", err)
	}
	if configHasSystemProxy(h.handler.lastConfig) {
		t.Fatalf("linux runtime config must keep set_system_proxy=false for root helper")
	}
	calls := fakeProxy.snapshot()
	if len(calls) != 1 || !calls[0].enabled || calls[0].host != defaultSystemProxyHost || calls[0].port != profile.DefaultMixedPort {
		t.Fatalf("unexpected sysproxy calls after enable: %+v", calls)
	}

	// 运行中修改 MixedPort：系统代理应使用新端口重新应用。
	newPort := 17890
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{MixedPort: &newPort}); err != nil {
		t.Fatalf("UpdateSettings(MixedPort): %v", err)
	}
	calls = fakeProxy.snapshot()
	if len(calls) != 2 || !calls[1].enabled || calls[1].port != newPort {
		t.Fatalf("unexpected sysproxy calls after port update: %+v", calls)
	}

	// StopCore 应自动关闭系统代理，避免残留无效代理指向已停止端口。
	if _, err := h.svc.StopCore(ctx); err != nil {
		t.Fatalf("StopCore: %v", err)
	}
	calls = fakeProxy.snapshot()
	if len(calls) != 3 || calls[2].enabled {
		t.Fatalf("expected sysproxy disabled on StopCore, got %+v", calls)
	}

	// StartCore 应恢复已开启的系统代理。
	if _, err := h.svc.StartCore(ctx); err != nil {
		t.Fatalf("StartCore: %v", err)
	}
	calls = fakeProxy.snapshot()
	if len(calls) != 4 || !calls[3].enabled || calls[3].port != newPort {
		t.Fatalf("expected sysproxy re-enabled on StartCore, got %+v", calls)
	}

	// 运行中通过 UpdateSettings 关闭系统代理。
	sysProxyOff := false
	if _, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{SystemProxyEnabled: &sysProxyOff}); err != nil {
		t.Fatalf("UpdateSettings(SystemProxyEnabled=false): %v", err)
	}
	calls = fakeProxy.snapshot()
	if len(calls) != 5 || calls[4].enabled {
		t.Fatalf("expected sysproxy disabled on UpdateSettings, got %+v", calls)
	}
}

func configHasSystemProxy(raw []byte) bool {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	inbounds, _ := doc["inbounds"].([]any)
	for _, item := range inbounds {
		obj, _ := item.(map[string]any)
		if obj["type"] == "mixed" {
			v, _ := obj["set_system_proxy"].(bool)
			return v
		}
	}
	return false
}
