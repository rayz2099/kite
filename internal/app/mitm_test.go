package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/subscription"
)

func TestKiteServiceMITMLifecycleAndRollback(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t, subscription.NewFetcher(nil))
	handler := h.handler
	handler.running = true
	handler.mitmEntries = []mitm.Entry{
		{
			ID:                  "cap-1",
			Complete:            true,
			Timestamp:           time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC).UnixMilli(),
			DurationMs:          42,
			Scheme:              "https",
			Host:                "api.example.com",
			Method:              http.MethodPost,
			Path:                "/v1/items",
			Status:              http.StatusCreated,
			ClientIP:            "192.168.1.50",
			ProcessName:         "curl",
			RequestHeaders:      map[string][]string{"Content-Type": {"application/json"}},
			ResponseHeaders:     map[string][]string{"Content-Type": {"application/json"}},
			DecodedRequestBody:  `{"hello":"world"}`,
			DecodedResponseBody: `{"ok":true}`,
			ContentType:         "application/json",
		},
	}

	svc := h.svc
	t.Cleanup(func() {
		_ = svc.Close(context.Background())
	})
	ctx := context.Background()

	st, err := svc.GetMITMStatus(ctx)
	if err != nil {
		t.Fatalf("GetMITMStatus() error = %v", err)
	}
	if !st.CoreRunning || st.CaptureCount != 1 || st.CACertPath == "" || st.CAFingerprint == "" {
		t.Fatalf("unexpected initial MITMStatus: %+v", st)
	}

	// 验证热更新开启成功后再模拟 IPC 失败回滚持久化的 Enabled 状态。
	st, err = svc.SetMITMEnabled(ctx, true)
	if err != nil || !st.Enabled {
		t.Fatalf("SetMITMEnabled(true) = (%+v, %v)", st, err)
	}

	handler.mu.Lock()
	handler.mitmToggleErr = errors.New("boom")
	handler.mu.Unlock()
	if _, err := svc.SetMITMEnabled(ctx, false); err == nil {
		t.Fatal("SetMITMEnabled(false) expected error on IPC failure, got nil")
	}
	handler.mu.Lock()
	handler.mitmToggleErr = nil
	handler.mu.Unlock()

	persisted, err := svc.mitmStore.Load()
	if err != nil || !persisted.Enabled {
		t.Fatalf("expected persisted enabled=true rollback after IPC failure, got (%+v, %v)", persisted, err)
	}

	// Scope 添加、查询与删除闭环。
	st, err = svc.AddMITMScope(ctx, mitm.Scope{ID: "dev-iphone", ClientIP: []string{"192.168.1.50"}})
	if err != nil || len(st.Scopes) != 1 || st.Scopes[0].ID != "dev-iphone" {
		t.Fatalf("AddMITMScope() = (%+v, %v)", st, err)
	}
	st, err = svc.RemoveMITMScope(ctx, "dev-iphone")
	if err != nil || len(st.Scopes) != 0 {
		t.Fatalf("RemoveMITMScope() = (%+v, %v)", st, err)
	}

	// HTTP Rewrite 规则增删改开关闭环。
	st, err = svc.AddMITMRewrite(ctx, mitm.RewriteRule{
		ID:       "rw-1",
		Name:     "Mock API",
		Enabled:  true,
		Type:     "mock",
		URLRegex: `^https://api\.example\.com/ping$`,
		MockBody: `{"pong":true}`,
	})
	if err != nil || len(st.Rewrites) != 1 || st.Rewrites[0].ID != "rw-1" {
		t.Fatalf("AddMITMRewrite() = (%+v, %v)", st, err)
	}
	st, err = svc.ToggleMITMRewrite(ctx, "rw-1", false)
	if err != nil || st.Rewrites[0].Enabled {
		t.Fatalf("ToggleMITMRewrite(false) = (%+v, %v)", st, err)
	}
	st, err = svc.RemoveMITMRewrite(ctx, "rw-1")
	if err != nil || len(st.Rewrites) != 0 {
		t.Fatalf("RemoveMITMRewrite() = (%+v, %v)", st, err)
	}

	// SkipMediaBody 切换与场景分组 + prefix forward 自动推导 Scope 闭环。
	st, err = svc.SetMITMSkipMediaBody(ctx, false)
	if err != nil || st.SkipMediaBody {
		t.Fatalf("SetMITMSkipMediaBody(false) = (%+v, %v)", st, err)
	}
	st, err = svc.AddMITMGroup(ctx, mitm.Group{ID: "dt-dev", Name: "堆糖联调", Enabled: true})
	if err != nil || len(st.Groups) != 1 {
		t.Fatalf("AddMITMGroup() = (%+v, %v)", st, err)
	}
	st, err = svc.AddMITMRewrite(ctx, mitm.RewriteRule{
		ID:        "dt-h5",
		Name:      "H5 走 wale",
		GroupID:   "dt-dev",
		MatchMode: "prefix",
		Enabled:   true,
		Type:      "forward",
		URLRegex:  "https://m.duitang.com/static/",
		Target:    "http://wale:5173/",
	})
	if err != nil || len(st.DerivedScopes) != 1 || st.DerivedScopes[0].Domain[0] != "m.duitang.com" {
		t.Fatalf("expected derived scope for m.duitang.com, got (%+v, %v)", st.DerivedScopes, err)
	}
	st, err = svc.ToggleMITMGroup(ctx, "dt-dev", false)
	if err != nil || len(st.DerivedScopes) != 0 {
		t.Fatalf("disabled group should clear derived scope: (%+v, %v)", st.DerivedScopes, err)
	}
	st, err = svc.RemoveMITMGroup(ctx, "dt-dev")
	if err != nil || len(st.Groups) != 0 {
		t.Fatalf("RemoveMITMGroup() = (%+v, %v)", st, err)
	}
	st, err = svc.RemoveMITMRewrite(ctx, "dt-h5")
	if err != nil {
		t.Fatalf("RemoveMITMRewrite(dt-h5): %v", err)
	}

	// cURL 与 HAR 导出校验。
	curlCmd, err := svc.ExportMITMCURL(ctx, "cap-1")
	if err != nil || !strings.Contains(curlCmd, "https://api.example.com/v1/items") {
		t.Fatalf("ExportMITMCURL() = (%q, %v)", curlCmd, err)
	}

	harJSON, err := svc.ExportMITMHAR(ctx, mitm.CaptureFilter{})
	if err != nil {
		t.Fatalf("ExportMITMHAR() error = %v", err)
	}
	var harDoc struct {
		Log struct {
			Entries []any `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(harJSON), &harDoc); err != nil || len(harDoc.Log.Entries) != 1 {
		t.Fatalf("ExportMITMHAR() invalid HAR (%v): %s", err, harJSON)
	}

	// 移动端局域网 CA 引导 HTTP 服务启停校验。
	info, err := svc.StartMITMOnboarding(ctx)
	if err != nil || !info.Running || info.CertURL == "" || info.MobileConfigURL == "" {
		t.Fatalf("StartMITMOnboarding() = (%+v, %v)", info, err)
	}
	if err := svc.StopMITMOnboarding(ctx); err != nil {
		t.Fatalf("StopMITMOnboarding() error = %v", err)
	}
	if after := svc.mitmOnboarding.Info(); after.Running {
		t.Fatalf("expected onboarding stopped, got %+v", after)
	}

	// SaveMITMHAR 取消与正常写入测试。
	h.desktop.mu.Lock()
	h.desktop.saveFilePath = ""
	h.desktop.mu.Unlock()
	canceledPath, err := svc.SaveMITMHAR(ctx, mitm.CaptureFilter{})
	if err != nil || canceledPath != "" {
		t.Fatalf("SaveMITMHAR() canceled = (%q, %v), want empty", canceledPath, err)
	}

	rawTarget := filepath.Join(t.TempDir(), "my-export")
	h.desktop.mu.Lock()
	h.desktop.saveFilePath = rawTarget
	h.desktop.mu.Unlock()
	savedPath, err := svc.SaveMITMHAR(ctx, mitm.CaptureFilter{})
	if err != nil {
		t.Fatalf("SaveMITMHAR() write error = %v", err)
	}
	if savedPath != rawTarget+".har" {
		t.Fatalf("SaveMITMHAR() path = %q, want %q", savedPath, rawTarget+".har")
	}
	if h.desktop.lastSaveName == "" || !strings.HasPrefix(h.desktop.lastSaveName, "kite-capture-") || !strings.HasSuffix(h.desktop.lastSaveName, ".har") {
		t.Fatalf("unexpected default save filename %q", h.desktop.lastSaveName)
	}
	written, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", savedPath, err)
	}
	if err := json.Unmarshal(written, &harDoc); err != nil || len(harDoc.Log.Entries) != 1 {
		t.Fatalf("saved HAR invalid (%v): %s", err, string(written))
	}
}
