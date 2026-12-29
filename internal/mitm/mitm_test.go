package mitm

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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

	hash, err := ca.AndroidSystemHash()
	if err != nil || len(hash) != 8 {
		t.Fatalf("unexpected AndroidSystemHash: %q err=%v", hash, err)
	}
	if opensslBin, lookErr := exec.LookPath("openssl"); lookErr == nil {
		certFile := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(certFile, pemBytes, 0o600); err != nil {
			t.Fatalf("write temp cert: %v", err)
		}
		out, err := exec.Command(opensslBin, "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", certFile).Output()
		if err != nil {
			t.Fatalf("openssl subject_hash_old: %v", err)
		}
		want := strings.TrimSpace(string(out))
		if hash != want {
			t.Fatalf("AndroidSystemHash() = %q, openssl = %q", hash, want)
		}
	}

	nsc := string(BuildAndroidNetworkSecurityConfig())
	if !strings.Contains(nsc, `<certificates src="user" />`) {
		t.Fatalf("invalid network_security_config.xml: %s", nsc)
	}

	zipBytes, err := BuildAndroidMagiskModuleZip(pemBytes, hash)
	if err != nil {
		t.Fatalf("BuildAndroidMagiskModuleZip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open magisk zip: %v", err)
	}
	found := map[string]bool{}
	for _, f := range zr.File {
		found[f.Name] = true
	}
	for _, want := range []string{"module.prop", "post-fs-data.sh", "system/etc/security/cacerts/" + hash + ".0"} {
		if !found[want] {
			t.Fatalf("magisk zip missing %q (got %v)", want, found)
		}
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

	if info.AndroidHash == "" || info.AndroidSysCertURL == "" || info.AndroidNSCURL == "" || info.AndroidMagiskURL == "" {
		t.Fatalf("expected android onboarding fields to be populated: %+v", info)
	}

	sysResp, err := http.Get(info.AndroidSysCertURL)
	if err != nil {
		t.Fatalf("GET android sys cert: %v", err)
	}
	sysBytes, _ := io.ReadAll(sysResp.Body)
	_ = sysResp.Body.Close()
	if sysResp.StatusCode != http.StatusOK || !strings.Contains(string(sysBytes), "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected android sys cert response: status=%d", sysResp.StatusCode)
	}

	nscResp, err := http.Get(info.AndroidNSCURL)
	if err != nil {
		t.Fatalf("GET android nsc: %v", err)
	}
	nscBytes, _ := io.ReadAll(nscResp.Body)
	_ = nscResp.Body.Close()
	if nscResp.StatusCode != http.StatusOK || !strings.Contains(string(nscBytes), "network-security-config") {
		t.Fatalf("unexpected android nsc response: status=%d", nscResp.StatusCode)
	}

	magiskResp, err := http.Get(info.AndroidMagiskURL)
	if err != nil {
		t.Fatalf("GET android magisk zip: %v", err)
	}
	magiskBytes, _ := io.ReadAll(magiskResp.Body)
	_ = magiskResp.Body.Close()
	if magiskResp.StatusCode != http.StatusOK || len(magiskBytes) < 100 {
		t.Fatalf("unexpected android magisk response: status=%d len=%d", magiskResp.StatusCode, len(magiskBytes))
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

func TestGroupsPrefixCompileAndEffectiveScopes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cfg, err := store.Load()
	if err != nil || !cfg.ShouldSkipMediaBody() {
		t.Fatalf("default ShouldSkipMediaBody = %v, err = %v", cfg.ShouldSkipMediaBody(), err)
	}
	if _, err := store.SetSkipMediaBody(false); err != nil {
		t.Fatalf("SetSkipMediaBody: %v", err)
	}
	cfg, err = store.Load()
	if err != nil || cfg.ShouldSkipMediaBody() {
		t.Fatalf("expected SkipMediaBody=false, got %v (err=%v)", cfg.ShouldSkipMediaBody(), err)
	}

	cfg, err = store.AddGroup(Group{
		ID:      "dt-dev",
		Name:    "堆糖联调",
		Enabled: true,
		Domains: []string{"api.duitang.com"},
	})
	if err != nil || len(cfg.Groups) != 1 {
		t.Fatalf("AddGroup: (%+v, %v)", cfg, err)
	}

	cfg, err = store.AddRewrite(RewriteRule{
		ID:        "dt-static",
		Name:      "静态资源走 wale",
		GroupID:   "dt-dev",
		MatchMode: "prefix",
		Enabled:   true,
		Type:      "forward",
		URLRegex:  "https://m.duitang.com/static/",
		Target:    "http://wale:5173/",
		RequestSet: map[string]string{
			"X-Env": "t123",
		},
	})
	if err != nil {
		t.Fatalf("AddRewrite(forward): %v", err)
	}

	if host := ExtractLiteralHost("prefix", "https://m.duitang.com/static/"); host != "m.duitang.com" {
		t.Fatalf("ExtractLiteralHost(prefix) = %q", host)
	}
	if host := ExtractLiteralHost("regex", `^https://api\.duitang\.com/v1/.*$`); host != "api.duitang.com" {
		t.Fatalf("ExtractLiteralHost(regex) = %q", host)
	}

	compiled, err := CompileRewrite(cfg.Rewrites[0])
	if err != nil {
		t.Fatalf("CompileRewrite: %v", err)
	}
	if compiled.URLRegex != `^https://m\.duitang\.com/static/(.*)$` || compiled.Target != "http://wale:5173/$1" {
		t.Fatalf("unexpected compiled rewrite: %+v", compiled)
	}

	_, derived, all := EffectiveScopes(cfg)
	if len(derived) != 1 || len(all) != 1 {
		t.Fatalf("expected 1 derived scope, got derived=%+v all=%+v", derived, all)
	}
	if len(derived[0].Domain) != 2 || derived[0].Domain[0] != "api.duitang.com" || derived[0].Domain[1] != "m.duitang.com" {
		t.Fatalf("unexpected derived domains: %+v", derived[0].Domain)
	}
	if len(EffectiveRewrites(cfg)) != 1 {
		t.Fatalf("expected 1 effective rewrite")
	}

	cfg, grp, err := store.ToggleGroup("dt-dev", false)
	if err != nil || grp.Enabled {
		t.Fatalf("ToggleGroup(false): (%+v, %v)", grp, err)
	}
	_, derivedOff, _ := EffectiveScopes(cfg)
	if len(derivedOff) != 0 || len(EffectiveRewrites(cfg)) != 0 {
		t.Fatalf("disabled group should yield empty effective state: scopes=%+v rewrites=%+v", derivedOff, EffectiveRewrites(cfg))
	}

	cfg, err = store.RemoveGroup("dt-dev")
	if err != nil || len(cfg.Groups) != 0 || cfg.Rewrites[0].GroupID != "" || cfg.Rewrites[0].Enabled {
		t.Fatalf("RemoveGroup on disabled group should ungroup AND disable child rules: %+v err=%v", cfg, err)
	}

	// 存量未分组规则不得自动推导 Scope，避免破坏手工 ClientIP Scope 约束。
	_, derivedUngrouped, _ := EffectiveScopes(Config{
		Scopes:   []Scope{{ID: "manual", Domain: []string{"api.duitang.com"}, ClientIP: []string{"192.168.1.20"}}},
		Rewrites: []RewriteRule{{ID: "legacy", Enabled: true, Type: "header", URLRegex: `^https://api\.duitang\.com/`}},
	})
	if len(derivedUngrouped) != 0 {
		t.Fatalf("ungrouped rewrite must not derive scopes: %+v", derivedUngrouped)
	}

	// ExtractLiteralHost 不得从带正则元字符的 host 截断推导伪域名。
	if badHost := ExtractLiteralHost("regex", `^https://api(foo|bar)\.example\.com/`); badHost != "" {
		t.Fatalf("expected empty literal host for regex alternation, got %q", badHost)
	}

	// Prefix 无路径时增加 authority 边界，防止误匹配 api.example.com.evil。
	boundary, err := CompileRewrite(RewriteRule{
		ID:        "b1",
		MatchMode: "prefix",
		Type:      "forward",
		URLRegex:  "https://api.example.com",
		Target:    "http://wale:8080",
	})
	if err != nil || boundary.URLRegex != `^https://api\.example\.com(/.*|\?.*|$)` {
		t.Fatalf("unexpected boundary compile: (%+v, %v)", boundary, err)
	}

	// 校验非法 matchMode、保留 group id / scope prefix 与未知 groupId 引用。
	if err := ValidateRewriteRule(RewriteRule{ID: "bad-mm", MatchMode: "prefx", Type: "redirect", URLRegex: "https://a.com/", Target: "https://b.com/"}); err == nil {
		t.Fatalf("expected error for invalid matchMode")
	}
	if err := ValidateGroup(Group{ID: "default", Name: "bad"}); err == nil {
		t.Fatalf("expected error for reserved group id default")
	}
	if err := (Config{Scopes: []Scope{{ID: "group:dev", Domain: []string{"a.com"}}}}).Validate(); err == nil {
		t.Fatalf("expected error for reserved scope id prefix group:")
	}
	if err := (Config{Rewrites: []RewriteRule{{ID: "orphan", GroupID: "missing", Type: "reject", URLRegex: `^https://a\.com/`}}}).Validate(); err == nil {
		t.Fatalf("expected error for unknown groupId reference")
	}
}
