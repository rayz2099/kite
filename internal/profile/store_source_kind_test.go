package profile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreSourceKindNormalizationAndUserInfo(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// 模拟历史未包含 sourceKind 字段的 subscriptions.json，验证读取时自动按协议归类为 url 或 file。
	legacyJSON := `[
  {
    "id": "legacy-http",
    "name": "LegacyHTTP",
    "url": "https://example.com/sub.yaml",
    "format": "clash",
    "useProxy": false,
    "nodeCount": 2,
    "updatedAt": "2026-01-01T00:00:00Z"
  },
  {
    "id": "legacy-file",
    "name": "LegacyFile",
    "url": "/tmp/local-sub.yaml",
    "format": "clash",
    "useProxy": false,
    "nodeCount": 1,
    "updatedAt": "2026-01-01T00:00:00Z"
  }
]`
	if err := os.WriteFile(filepath.Join(dir, subscriptionsFileName), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy subscriptions.json: %v", err)
	}

	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	subs, err := store.ListSubscriptions()
	if err != nil {
		t.Fatalf("ListSubscriptions: %v", err)
	}
	if len(subs) != 2 {
		t.Fatalf("len(subs) = %d, want 2", len(subs))
	}
	if subs[0].SourceKind != SourceKindURL {
		t.Fatalf("subs[0].SourceKind = %q, want %q", subs[0].SourceKind, SourceKindURL)
	}
	if subs[1].SourceKind != SourceKindFile {
		t.Fatalf("subs[1].SourceKind = %q, want %q", subs[1].SourceKind, SourceKindFile)
	}

	info := &SubscriptionUserInfo{
		UploadBytes:   100,
		DownloadBytes: 200,
		TotalBytes:    1000,
		ExpireUnix:    1800000000,
	}
	updated, err := store.UpdateSubscriptionRefresh("legacy-http", 5, time.Now().UTC(), "", info)
	if err != nil {
		t.Fatalf("UpdateSubscriptionRefresh: %v", err)
	}
	if updated.UploadBytes != 100 || updated.DownloadBytes != 200 || updated.TotalBytes != 1000 || updated.ExpireUnix != 1800000000 {
		t.Fatalf("unexpected userInfo persisted: %+v", updated)
	}

	filtered, err := store.SetSubscriptionExclude("legacy-http", "HK|SG")
	if err != nil {
		t.Fatalf("SetSubscriptionExclude: %v", err)
	}
	if filtered.ExcludePattern != "HK|SG" {
		t.Fatalf("ExcludePattern = %q, want %q", filtered.ExcludePattern, "HK|SG")
	}
}
