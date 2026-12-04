package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

func TestPickSubscriptionFileRPC(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newTestHarness(t, nil)

	h.desktop.pickedFilePath = "/tmp/example-sub.yaml"
	got, err := h.svc.PickSubscriptionFile(ctx)
	if err != nil {
		t.Fatalf("PickSubscriptionFile error = %v", err)
	}
	if got != "/tmp/example-sub.yaml" {
		t.Fatalf("PickSubscriptionFile = %q, want %q", got, "/tmp/example-sub.yaml")
	}

	h.desktop.pickedFilePath = ""
	got, err = h.svc.PickSubscriptionFile(ctx)
	if err != nil {
		t.Fatalf("PickSubscriptionFile(cancel) error = %v", err)
	}
	if got != "" {
		t.Fatalf("PickSubscriptionFile(cancel) = %q, want empty", got)
	}

	wantErr := errors.New("dialog unavailable")
	h.desktop.pickFileErr = wantErr
	if _, err := h.svc.PickSubscriptionFile(ctx); !errors.Is(err, wantErr) {
		t.Fatalf("PickSubscriptionFile(err) = %v, want %v", err, wantErr)
	}
}

func TestLocalFileSubscriptionLifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newTestHarness(t, nil)

	subPath := filepath.Join(t.TempDir(), "local-airport.yaml")
	if err := os.WriteFile(subPath, []byte(sampleClashYAML), 0o600); err != nil {
		t.Fatalf("write local subscription: %v", err)
	}

	// 使用 file:// URI 导入本地文件，验证自动规范化为绝对路径、标记为 file、强制 UseProxy=false 并立即生成 Draft。
	fileURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(subPath)}).String()
	added, err := h.svc.AddSubscription(ctx, "LocalSub", fileURI, "auto", true, "")
	if err != nil {
		t.Fatalf("AddSubscription(local file) error = %v", err)
	}
	if added.SourceKind != profile.SourceKindFile {
		t.Fatalf("SourceKind = %q, want %q", added.SourceKind, profile.SourceKindFile)
	}
	if added.URL != subPath {
		t.Fatalf("URL = %q, want %q", added.URL, subPath)
	}
	if added.UseProxy {
		t.Fatalf("UseProxy = true for local file subscription, want false")
	}
	if !added.HasDraft || added.NodeCount != 2 {
		t.Fatalf("added local subscription = %+v, want HasDraft=true NodeCount=2", added)
	}

	// 首次 Apply 启动 Core。
	coreStatus, err := h.svc.ApplySubscription(ctx, added.ID)
	if err != nil {
		t.Fatalf("ApplySubscription(local) error = %v", err)
	}
	if !coreStatus.Running || coreStatus.ActiveProfileID != added.ID {
		t.Fatalf("coreStatus after Apply = %+v", coreStatus)
	}

	// 修改磁盘上的本地订阅文件，验证 Refresh 重新读取并更新 Draft 节点数而不中断运行中的 Core。
	if err := os.WriteFile(subPath, []byte(sampleClashYAMLUpdated), 0o600); err != nil {
		t.Fatalf("update local subscription on disk: %v", err)
	}

	refreshed, err := h.svc.RefreshSubscription(ctx, added.ID, true)
	if err != nil {
		t.Fatalf("RefreshSubscription(local) error = %v", err)
	}
	if refreshed.NodeCount != 3 || refreshed.UseProxy {
		t.Fatalf("refreshed local subscription = %+v, want NodeCount=3 UseProxy=false", refreshed)
	}

	// 再次 Apply 触发热重载生效。
	reloaded, err := h.svc.ApplySubscription(ctx, added.ID)
	if err != nil {
		t.Fatalf("ApplySubscription(local updated) error = %v", err)
	}
	if !reloaded.Running || h.handler.reloadCalls != 1 {
		t.Fatalf("reloaded = %+v, reloadCalls = %d, want Running=true reloadCalls=1", reloaded, h.handler.reloadCalls)
	}
}

func TestHTTPSubscriptionUserInfoAndExcludeFilter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1798761600")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleClashYAMLUpdated))
	}))
	defer srv.Close()

	h := newTestHarness(t, subscription.NewFetcher(srv.Client()))

	added, err := h.svc.AddSubscription(ctx, "Airport", srv.URL, "clash", false, "SG-")
	if err != nil {
		t.Fatalf("AddSubscription(http) error = %v", err)
	}
	if gotUA != subscription.UserAgentClashMeta {
		t.Fatalf("User-Agent = %q, want %q", gotUA, subscription.UserAgentClashMeta)
	}
	if added.SourceKind != profile.SourceKindURL {
		t.Fatalf("SourceKind = %q, want %q", added.SourceKind, profile.SourceKindURL)
	}
	if added.NodeCount != 2 || added.ExcludePattern != "SG-" {
		t.Fatalf("added = %+v, want NodeCount=2 ExcludePattern=SG-", added)
	}
	if added.UploadBytes != 100 || added.DownloadBytes != 200 || added.TotalBytes != 1000 || added.ExpireUnix != 1798761600 {
		t.Fatalf("unexpected userinfo on SubscriptionItem: %+v", added)
	}

	// 更新排除正则后再刷新，确认新过滤规则生效。
	filtered, err := h.svc.UpdateSubscriptionFilter(ctx, added.ID, "JP-|SG-")
	if err != nil {
		t.Fatalf("UpdateSubscriptionFilter error = %v", err)
	}
	if filtered.ExcludePattern != "JP-|SG-" {
		t.Fatalf("ExcludePattern = %q, want JP-|SG-", filtered.ExcludePattern)
	}

	refreshed, err := h.svc.RefreshSubscription(ctx, added.ID, false)
	if err != nil {
		t.Fatalf("RefreshSubscription error = %v", err)
	}
	if refreshed.NodeCount != 1 {
		t.Fatalf("refreshed.NodeCount = %d, want 1", refreshed.NodeCount)
	}
}
