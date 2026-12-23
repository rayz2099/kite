package mitm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func TestCAManagerSubjectKeyIDAndMobileConfig(t *testing.T) {
	t.Parallel()

	ca, err := NewCAManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewCAManager: %v", err)
	}
	if err := ca.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	pemBytes, err := ca.CertPEM()
	if err != nil {
		t.Fatalf("CertPEM: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatalf("failed to decode PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !cert.IsCA || len(cert.SubjectKeyId) == 0 {
		t.Fatalf("expected IsCA=true and non-empty SubjectKeyId, got IsCA=%v SKI=%x", cert.IsCA, cert.SubjectKeyId)
	}

	fp, err := ca.FingerprintSHA256()
	if err != nil || len(fp) != 64 {
		t.Fatalf("unexpected FingerprintSHA256: %q err=%v", fp, err)
	}

	mc := string(BuildIOSMobileConfig(block.Bytes))
	if !strings.Contains(mc, "com.apple.security.root") || !strings.Contains(mc, "Kite Root CA") {
		t.Fatalf("invalid mobileconfig payload: %s", mc)
	}
}

func TestStorePersistenceAndValidation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cfg, err := store.SetEnabled(true)
	if err != nil || !cfg.Enabled {
		t.Fatalf("SetEnabled(true): cfg=%+v err=%v", cfg, err)
	}

	if _, err := store.AddScope(Scope{ID: "bad", ClientIP: []string{"0.0.0.0/0"}}); err == nil {
		t.Fatalf("expected 0.0.0.0/0 scope to fail validation")
	}

	if _, err := store.AddScope(Scope{
		ID:       "iphone",
		ClientIP: []string{"192.168.31.120"},
		Domain:   []string{"api.example.com"},
	}); err != nil {
		t.Fatalf("AddScope valid: %v", err)
	}

	reloaded, err := store.Load()
	if err != nil || !reloaded.Enabled || len(reloaded.Scopes) != 1 || reloaded.Scopes[0].ID != "iphone" {
		t.Fatalf("unexpected reloaded store config: %+v err=%v", reloaded, err)
	}

	if _, err := store.RemoveScope("iphone"); err != nil {
		t.Fatalf("RemoveScope: %v", err)
	}
	afterDel, _ := store.Load()
	if len(afterDel.Scopes) != 0 {
		t.Fatalf("expected empty scopes after removal, got %+v", afterDel.Scopes)
	}
}

func TestCaptureBufferUpsertEvictionDecompressionAndExport(t *testing.T) {
	t.Parallel()

	buf := NewCaptureBuffer(3)

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"hello":"gzip"}`))
	_ = gz.Close()

	var brBuf bytes.Buffer
	br := brotli.NewWriter(&brBuf)
	_, _ = br.Write([]byte(`{"hello":"brotli"}`))
	_ = br.Close()

	var zstBuf bytes.Buffer
	zw, _ := zstd.NewWriter(&zstBuf)
	_, _ = zw.Write([]byte(`{"hello":"zstd"}`))
	_ = zw.Close()

	// 先推 headers 阶段事件，再合并 complete 阶段事件。
	buf.Record(Entry{
		SessionID:      "s1",
		RequestID:      "req-1",
		Complete:       false,
		Timestamp:      1700000001000,
		Scheme:         "https",
		Host:           "api.example.com",
		Method:         http.MethodPost,
		Path:           "/v1/chat",
		Status:         200,
		ProcessName:    "curl",
		ClientIP:       "192.168.31.120",
		RequestHeaders: map[string][]string{"Authorization": {"Bearer tok"}},
		RequestBody:    []byte(`{"prompt":"hi"}`),
	})
	buf.Record(Entry{
		SessionID:        "s1",
		RequestID:        "req-1",
		Complete:         true,
		Timestamp:        1700000001200,
		DurationMs:       45,
		Host:             "api.example.com",
		Status:           200,
		ProcessName:      "curl",
		ClientIP:         "192.168.31.120",
		ResponseHeaders:  map[string][]string{"Content-Encoding": {"gzip"}, "Content-Type": {"application/json"}},
		ResponseBody:     gzBuf.Bytes(),
		ResponseBodySize: int64(gzBuf.Len()),
	})
	if buf.Count() != 1 {
		t.Fatalf("expected upsert to keep count=1, got %d", buf.Count())
	}

	got1, err := buf.Get("req-1")
	if err != nil {
		t.Fatalf("Get(req-1): %v", err)
	}
	if got1.DecodedResponseBody != `{"hello":"gzip"}` || string(got1.RequestBody) != `{"prompt":"hi"}` {
		t.Fatalf("unexpected decoded entry: %+v", got1)
	}

	curlCmd := FormatCURL(got1)
	if !strings.Contains(curlCmd, "https://api.example.com/v1/chat") || !strings.Contains(curlCmd, "Bearer tok") {
		t.Fatalf("unexpected curl format: %s", curlCmd)
	}

	harBytes, err := ExportHAR(buf.AllMatching(CaptureFilter{}), "0.0.8")
	if err != nil {
		t.Fatalf("ExportHAR: %v", err)
	}
	var parsedHAR map[string]any
	if err := json.Unmarshal(harBytes, &parsedHAR); err != nil {
		t.Fatalf("invalid HAR JSON: %v", err)
	}

	buf.Record(Entry{RequestID: "req-2", Host: "b.example", ResponseHeaders: map[string][]string{"Content-Encoding": {"br"}}, ResponseBody: brBuf.Bytes()})
	buf.Record(Entry{RequestID: "req-3", Host: "z.example", ResponseHeaders: map[string][]string{"Content-Encoding": {"zstd"}}, ResponseBody: zstBuf.Bytes()})
	buf.Record(Entry{RequestID: "req-4", Host: "evict.example"})

	if buf.Count() != 3 {
		t.Fatalf("expected capacity=3 eviction, got %d", buf.Count())
	}
	if _, err := buf.Get("req-1"); err == nil {
		t.Fatalf("expected req-1 to be evicted")
	}

	got2, _ := buf.Get("req-2")
	got3, _ := buf.Get("req-3")
	if got2.DecodedResponseBody != `{"hello":"brotli"}` || got3.DecodedResponseBody != `{"hello":"zstd"}` {
		t.Fatalf("unexpected br/zstd decompression: br=%q zstd=%q", got2.DecodedResponseBody, got3.DecodedResponseBody)
	}

	listed := buf.List(CaptureFilter{Domain: "b.example"})
	if len(listed.Items) != 1 || listed.Items[0].Host != "b.example" || len(listed.Groups.Domains) != 3 {
		t.Fatalf("unexpected List output: %+v", listed)
	}

	selected := buf.AllMatching(CaptureFilter{IDs: []string{got2.ID, got3.ID}})
	if len(selected) != 2 || selected[0].Host != "b.example" || selected[1].Host != "z.example" {
		t.Fatalf("AllMatching(IDs) = %+v, want [b.example, z.example]", selected)
	}
}

func TestOnboardingServerServesCertAndMobileConfig(t *testing.T) {
	t.Parallel()

	ca, err := NewCAManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewCAManager: %v", err)
	}
	srv := NewOnboardingServer(ca)
	info, err := srv.Start(1088)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	if !info.Running || info.ProxyPort != 1088 || !strings.HasSuffix(info.MobileConfigURL, "/kite-ca.mobileconfig") {
		t.Fatalf("unexpected onboarding info: %+v", info)
	}

	resp, err := http.Get(info.CertURL)
	if err != nil {
		t.Fatalf("GET cert: %v", err)
	}
	der, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET cert status = %d", resp.StatusCode)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("ParseCertificate downloaded DER: %v", err)
	}

	mcResp, err := http.Get(info.MobileConfigURL)
	if err != nil {
		t.Fatalf("GET mobileconfig: %v", err)
	}
	mcBytes, _ := io.ReadAll(mcResp.Body)
	_ = mcResp.Body.Close()
	if mcResp.StatusCode != http.StatusOK || !strings.Contains(string(mcBytes), "com.apple.security.root") {
		t.Fatalf("unexpected mobileconfig response: status=%d", mcResp.StatusCode)
	}
}

func TestStoreRewriteCRUDAndValidation(t *testing.T) {
	t.Parallel()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if _, err := store.AddRewrite(RewriteRule{ID: "bad", Type: "redirect", URLRegex: "["}); err == nil {
		t.Fatal("expected invalid regex error")
	}

	rule := RewriteRule{
		ID:       "r1",
		Name:     "Upgrade",
		Enabled:  true,
		Type:     "redirect",
		URLRegex: `^https://old\.example/(.*)$`,
		Target:   "https://new.example/$1",
		Status:   302,
	}
	cfg, err := store.AddRewrite(rule)
	if err != nil || len(cfg.Rewrites) != 1 {
		t.Fatalf("AddRewrite: (%+v, %v)", cfg, err)
	}

	cfg, updated, err := store.ToggleRewrite("r1", false)
	if err != nil || updated.Enabled || cfg.Rewrites[0].Enabled {
		t.Fatalf("ToggleRewrite: (%+v, %+v, %v)", cfg, updated, err)
	}

	cfg, err = store.UpdateRewrite(RewriteRule{
		ID:              "r1",
		Name:            "Body",
		Enabled:         true,
		Type:            "body",
		URLRegex:        `^https://api\.example/`,
		BodyPattern:     "free",
		BodyReplacement: "pro",
	})
	if err != nil || cfg.Rewrites[0].Type != "body" {
		t.Fatalf("UpdateRewrite: (%+v, %v)", cfg, err)
	}

	cfg, err = store.RemoveRewrite("r1")
	if err != nil || len(cfg.Rewrites) != 0 {
		t.Fatalf("RemoveRewrite: (%+v, %v)", cfg, err)
	}
}

func TestCaptureBufferMergesWebSocketLifecycleAndDiagnostics(t *testing.T) {
	t.Parallel()

	buf := NewCaptureBuffer(16)
	buf.Record(Entry{
		SessionID:        "ws.example.com-1",
		RequestID:        "ws-req-1",
		Complete:         false,
		Kind:             "websocket",
		TLSVersion:       "TLS 1.3",
		TLSResumed:       true,
		EarlyDataSkipped: 224,
		WSState:          "open",
		Host:             "ws.example.com",
		Method:           "GET",
		Path:             "/socket",
		Status:           101,
		Timestamp:        1000,
	})
	buf.Record(Entry{
		SessionID:        "ws.example.com-1",
		RequestID:        "ws-req-1",
		Complete:         true,
		Kind:             "websocket",
		WSState:          "closed",
		WSUpFrames:       3,
		WSDownFrames:     5,
		WSCloseCode:      1000,
		WSCloseReason:    "normal",
		RequestBodySize:  120,
		ResponseBodySize: 280,
		Host:             "ws.example.com",
		Method:           "GET",
		Path:             "/socket",
		Status:           101,
		Timestamp:        2000,
	})

	list := buf.List(CaptureFilter{})
	if len(list.Items) != 1 {
		t.Fatalf("expected 1 merged item, got %d", len(list.Items))
	}
	item := list.Items[0]
	if item.Kind != "websocket" || item.WSState != "closed" || !item.Complete {
		t.Fatalf("unexpected ws state: %+v", item)
	}
	if item.TLSVersion != "TLS 1.3" || !item.TLSResumed || item.EarlyDataSkipped != 224 {
		t.Fatalf("lost tls diagnostic fields on merge: %+v", item)
	}
	if item.WSUpFrames != 3 || item.WSDownFrames != 5 || item.WSCloseCode != 1000 || item.WSCloseReason != "normal" {
		t.Fatalf("unexpected ws counters: %+v", item)
	}
}
