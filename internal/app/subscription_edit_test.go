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

func TestUpdateSubscriptionHTTPAndLocalFile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleClashYAML))
	}))
	defer subSrv.Close()

	h := newTestHarness(t, subscription.NewFetcher(subSrv.Client()))

	// 1. 新增 HTTP 订阅并验证编辑名称、URL、格式、代理偏好与节点排除正则。
	added, err := h.svc.AddSubscription(ctx, "InitialHTTP", subSrv.URL, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription(http) error = %v", err)
	}

	nextURL := subSrv.URL + "/v2"
	editedHTTP, err := h.svc.UpdateSubscription(ctx, added.ID, "RenamedHTTP", nextURL, "auto", true, "HK-|SG-")
	if err != nil {
		t.Fatalf("UpdateSubscription(http) error = %v", err)
	}
	if editedHTTP.Name != "RenamedHTTP" ||
		editedHTTP.URL != nextURL ||
		editedHTTP.SourceKind != profile.SourceKindURL ||
		editedHTTP.Format != "auto" ||
		!editedHTTP.UseProxy ||
		editedHTTP.ExcludePattern != "HK-|SG-" {
		t.Fatalf("editedHTTP = %+v, unexpected fields", editedHTTP)
	}

	// 2. 新增本地文件订阅，编辑指向新本地文件与排除正则，验证立即校验并刷新 Draft。
	dir := t.TempDir()
	firstFile := filepath.Join(dir, "first.yaml")
	if err := os.WriteFile(firstFile, []byte(sampleClashYAML), 0o600); err != nil {
		t.Fatalf("write first local file: %v", err)
	}
	secondFile := filepath.Join(dir, "second.yaml")
	if err := os.WriteFile(secondFile, []byte(sampleClashYAMLUpdated), 0o600); err != nil {
		t.Fatalf("write second local file: %v", err)
	}

	localSub, err := h.svc.AddSubscription(ctx, "LocalInitial", firstFile, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription(local) error = %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, localSub.ID); err != nil {
		t.Fatalf("ApplySubscription(local) error = %v", err)
	}

	// 生效后 Draft 应已清理（HasDraft == false）。
	listedAfterApply, err := h.svc.ListSubscriptions(ctx)
	if err != nil {
		t.Fatalf("ListSubscriptions error = %v", err)
	}
	for _, item := range listedAfterApply {
		if item.ID == localSub.ID && (item.HasDraft || !item.Applied) {
			t.Fatalf("expected Applied=true HasDraft=false after ApplySubscription, got %+v", item)
		}
	}

	secondURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(secondFile)}).String()
	editedLocal, err := h.svc.UpdateSubscription(ctx, localSub.ID, "LocalUpdated", secondURI, "auto", true, "SG-")
	if err != nil {
		t.Fatalf("UpdateSubscription(local) error = %v", err)
	}
	if editedLocal.Name != "LocalUpdated" ||
		editedLocal.URL != secondFile ||
		editedLocal.SourceKind != profile.SourceKindFile ||
		editedLocal.UseProxy ||
		editedLocal.ExcludePattern != "SG-" ||
		!editedLocal.HasDraft ||
		editedLocal.NodeCount != 2 {
		t.Fatalf("editedLocal = %+v, want updated path/name/filter, UseProxy=false, HasDraft=true, NodeCount=2", editedLocal)
	}
}

func TestUpdateSubscriptionValidationErrors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	validFile := filepath.Join(dir, "valid.yaml")
	if err := os.WriteFile(validFile, []byte(sampleClashYAML), 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}

	h := newTestHarness(t, nil)
	added, err := h.svc.AddSubscription(ctx, "ValidSub", validFile, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription error = %v", err)
	}

	tests := []struct {
		name           string
		id             string
		subName        string
		rawSource      string
		format         string
		excludePattern string
		wantErr        error
	}{
		{
			name:      "empty id",
			id:        "",
			subName:   "Valid",
			rawSource: "https://example.com/sub",
			format:    "auto",
			wantErr:   profile.ErrInvalidID,
		},
		{
			name:      "empty name",
			id:        added.ID,
			subName:   "   ",
			rawSource: "https://example.com/sub",
			format:    "auto",
			wantErr:   profile.ErrInvalidConfig,
		},
		{
			name:      "invalid remote scheme",
			id:        added.ID,
			subName:   "BadURL",
			rawSource: "ftp://example.com/sub",
			format:    "auto",
			wantErr:   subscription.ErrInvalidURL,
		},
		{
			name:      "invalid format",
			id:        added.ID,
			subName:   "BadFormat",
			rawSource: "https://example.com/sub",
			format:    "unknown-fmt",
			wantErr:   subscription.ErrUnsupportedFormat,
		},
		{
			name:           "invalid exclude regex",
			id:             added.ID,
			subName:        "BadRegex",
			rawSource:      "https://example.com/sub",
			format:         "auto",
			excludePattern: "[unclosed",
			wantErr:        subscription.ErrInvalidExcludePattern,
		},
		{
			name:      "missing local file",
			id:        added.ID,
			subName:   "MissingFile",
			rawSource: filepath.Join(dir, "does-not-exist.yaml"),
			format:    "auto",
			wantErr:   os.ErrNotExist,
		},
		{
			name:      "unknown subscription id",
			id:        "nonexistent-id",
			subName:   "Ghost",
			rawSource: "https://example.com/sub",
			format:    "auto",
			wantErr:   profile.ErrNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := h.svc.UpdateSubscription(ctx, tc.id, tc.subName, tc.rawSource, tc.format, false, tc.excludePattern)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("UpdateSubscription() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestHelperVersionMismatchAndAutoRestore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newTestHarness(t, nil)

	// 1. Helper 版本落后时 HelperNeedsUpdate 应为 true。
	h.handler.mu.Lock()
	h.handler.version = "0.0.2-alpha.2"
	h.handler.mu.Unlock()

	stMismatch, err := h.svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(mismatch) error = %v", err)
	}
	if stMismatch.HelperVersion != "0.0.2-alpha.2" || !stMismatch.HelperNeedsUpdate {
		t.Fatalf("stMismatch = (HelperVersion=%q, HelperNeedsUpdate=%v), want (0.0.2-alpha.2, true)", stMismatch.HelperVersion, stMismatch.HelperNeedsUpdate)
	}

	// 2. Helper 版本带 v 前缀但语义一致时 HelperNeedsUpdate 应为 false。
	h.handler.mu.Lock()
	h.handler.version = "v" + DefaultVersion
	h.handler.mu.Unlock()

	stMatch, err := h.svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(match) error = %v", err)
	}
	if stMatch.HelperVersion != "v"+DefaultVersion || stMatch.HelperNeedsUpdate {
		t.Fatalf("stMatch = (HelperVersion=%q, HelperNeedsUpdate=%v), want (v%s, false)", stMatch.HelperVersion, stMatch.HelperNeedsUpdate, DefaultVersion)
	}

	// 3. 运行中触发 InstallHelper 重装，验证重装后自动拉起 Core。
	subFile := filepath.Join(t.TempDir(), "restore.yaml")
	if err := os.WriteFile(subFile, []byte(sampleClashYAML), 0o600); err != nil {
		t.Fatalf("write sub file: %v", err)
	}
	added, err := h.svc.AddSubscription(ctx, "RestoreSub", subFile, "clash", false, "")
	if err != nil {
		t.Fatalf("AddSubscription error = %v", err)
	}
	if _, err := h.svc.ApplySubscription(ctx, added.ID); err != nil {
		t.Fatalf("ApplySubscription error = %v", err)
	}

	fakeBin := filepath.Join(t.TempDir(), "kite-helper")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake helper binary: %v", err)
	}
	h.svc.helperBinary = fakeBin
	h.svc.installFn = func(_ context.Context, _ string) error {
		// 模拟重装 Helper 导致旧 Core 停止。
		h.handler.mu.Lock()
		h.handler.running = false
		h.handler.version = DefaultVersion
		h.handler.mu.Unlock()
		return nil
	}

	if err := h.svc.InstallHelper(ctx); err != nil {
		t.Fatalf("InstallHelper error = %v", err)
	}

	afterInstall, err := h.svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState(afterInstall) error = %v", err)
	}
	if !afterInstall.Core.Running || afterInstall.HelperNeedsUpdate {
		t.Fatalf("afterInstall = (Running=%v, HelperNeedsUpdate=%v), want (true, false)", afterInstall.Core.Running, afterInstall.HelperNeedsUpdate)
	}
}

func TestShowTraySpeedDefaultAndToggle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newTestHarness(t, nil)

	initial, err := h.svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings error = %v", err)
	}
	if !initial.ShowTraySpeed {
		t.Fatalf("expected default ShowTraySpeed = true, got false")
	}

	off := false
	disabled, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{ShowTraySpeed: &off})
	if err != nil {
		t.Fatalf("UpdateSettings(off) error = %v", err)
	}
	if disabled.ShowTraySpeed {
		t.Fatalf("expected ShowTraySpeed = false after toggle off")
	}

	// 再次读取验证持久化未被默认值覆盖。
	reloaded, err := h.svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings(reloaded) error = %v", err)
	}
	if reloaded.ShowTraySpeed {
		t.Fatalf("expected persisted ShowTraySpeed = false, got true")
	}

	on := true
	enabled, err := h.svc.UpdateSettings(ctx, UpdateSettingsRequest{ShowTraySpeed: &on})
	if err != nil {
		t.Fatalf("UpdateSettings(on) error = %v", err)
	}
	if !enabled.ShowTraySpeed {
		t.Fatalf("expected ShowTraySpeed = true after toggle on")
	}
}

func TestFormatTraySpeed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		download int64
		upload   int64
		want     string
	}{
		{name: "zero rates", download: 0, upload: 0, want: "↓0B ↑0B"},
		{name: "negative clamped to zero", download: -10, upload: -5, want: "↓0B ↑0B"},
		{name: "bytes", download: 512, upload: 64, want: "↓512B ↑64B"},
		{name: "kilobytes", download: 42 * 1024, upload: 8 * 1024, want: "↓42K ↑8K"},
		{name: "megabytes decimal", download: 1258291, upload: 300 * 1024, want: "↓1.2M ↑300K"},
		{name: "megabytes double digit", download: 15 * 1024 * 1024, upload: 2 * 1024 * 1024, want: "↓15M ↑2.0M"},
		{name: "gigabytes", download: 2 * 1024 * 1024 * 1024, upload: 1024 * 1024, want: "↓2.0G ↑1.0M"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := formatTraySpeed(tc.download, tc.upload)
			if got != tc.want {
				t.Fatalf("formatTraySpeed(%d, %d) = %q, want %q", tc.download, tc.upload, got, tc.want)
			}
		})
	}
}
