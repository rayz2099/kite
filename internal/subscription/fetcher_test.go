package subscription

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestFetchWithProxyDirectAndProxyModes(t *testing.T) {
	t.Run("direct mode ignores HTTP_PROXY environment", func(t *testing.T) {
		var proxyHits atomic.Int32
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			proxyHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("via-proxy"))
		}))
		defer proxySrv.Close()

		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("direct-ok"))
		}))
		defer targetSrv.Close()

		// 故意设置环境变量指向 mock 代理，验证 Direct 模式绝不会静默走系统/环境代理。
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		t.Setenv("NO_PROXY", "")

		fetcher := NewFetcher(nil)
		body, err := fetcher.FetchWithProxy(context.Background(), targetSrv.URL, "")
		if err != nil {
			t.Fatalf("FetchWithProxy(direct) error = %v", err)
		}
		if string(body) != "direct-ok" {
			t.Fatalf("body = %q, want %q", string(body), "direct-ok")
		}
		if proxyHits.Load() != 0 {
			t.Fatalf("direct mode unexpectedly hit HTTP_PROXY %d times", proxyHits.Load())
		}
	})

	t.Run("proxy mode routes through explicit proxyURL", func(t *testing.T) {
		t.Parallel()

		var gotRequestURI string
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRequestURI = r.RequestURI
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("proxied-payload"))
		}))
		defer proxySrv.Close()

		fetcher := NewFetcher(nil)
		body, err := fetcher.FetchWithProxy(context.Background(), "http://example.invalid/sub.yaml", proxySrv.URL)
		if err != nil {
			t.Fatalf("FetchWithProxy(proxy) error = %v", err)
		}
		if string(body) != "proxied-payload" {
			t.Fatalf("body = %q, want %q", string(body), "proxied-payload")
		}
		if gotRequestURI != "http://example.invalid/sub.yaml" {
			t.Fatalf("proxy RequestURI = %q, want %q", gotRequestURI, "http://example.invalid/sub.yaml")
		}
	})

	t.Run("invalid proxyURL returns ErrInvalidURL", func(t *testing.T) {
		t.Parallel()

		fetcher := NewFetcher(nil)
		_, err := fetcher.FetchWithProxy(context.Background(), "http://example.invalid/sub", "ftp://127.0.0.1:1088")
		if !errors.Is(err, ErrInvalidURL) {
			t.Fatalf("FetchWithProxy(invalid proxy) err = %v, want %v", err, ErrInvalidURL)
		}
	})

	t.Run("non-200 returns HTTPStatusError wrapping ErrUnexpectedStatus", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		fetcher := NewFetcher(nil)
		_, err := fetcher.FetchWithProxy(context.Background(), srv.URL, "")
		if !errors.Is(err, ErrUnexpectedStatus) {
			t.Fatalf("err = %v, want %v", err, ErrUnexpectedStatus)
		}
		var statusErr *HTTPStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
			t.Fatalf("HTTPStatusError = %#v, want StatusCode 404", statusErr)
		}
	})
}

func TestIsLocalSource(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{name: "https url", raw: "https://example.com/sub.yaml", want: false},
		{name: "http uppercase", raw: "HTTP://example.com/sub.yaml", want: false},
		{name: "other remote scheme", raw: "ftp://example.com/sub.yaml", want: false},
		{name: "empty", raw: "   ", want: false},
		{name: "file uri", raw: "file:///tmp/sub.yaml", want: true},
		{name: "file uri localhost", raw: "file://localhost/tmp/sub.yaml", want: true},
		{name: "unix absolute path", raw: "/tmp/sub.yaml", want: true},
		{name: "home relative path", raw: "~/subs/sub.yaml", want: true},
		{name: "relative path", raw: "./sub.yaml", want: true},
		{name: "windows drive path", raw: `C:\Users\ray\sub.json`, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsLocalSource(tc.raw); got != tc.want {
				t.Fatalf("IsLocalSource(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeLocalPathAndReadLocalFile(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	validFile := filepath.Join(tmpDir, "my sub.yaml")
	validContent := []byte("proxies:\n  - name: HK-01\n")
	if err := os.WriteFile(validFile, validContent, 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}

	emptyFile := filepath.Join(tmpDir, "empty.yaml")
	if err := os.WriteFile(emptyFile, []byte("   \n\t "), 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}

	oversizedFile := filepath.Join(tmpDir, "oversized.yaml")
	oversized := bytes.Repeat([]byte("a"), int(DefaultMaxPayloadBytes)+1)
	if err := os.WriteFile(oversizedFile, oversized, 0o600); err != nil {
		t.Fatalf("write oversized file: %v", err)
	}

	fileURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(validFile)}).String()

	t.Run("normalize expands home prefix", func(t *testing.T) {
		t.Parallel()
		homeDir, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no user home dir: %v", err)
		}
		got, err := NormalizeLocalPath("~/kite-test/sub.yaml")
		if err != nil {
			t.Fatalf("NormalizeLocalPath(~/...) error = %v", err)
		}
		want := filepath.Join(homeDir, "kite-test", "sub.yaml")
		if got != want {
			t.Fatalf("NormalizeLocalPath = %q, want %q", got, want)
		}
	})

	t.Run("normalize rejects remote schemes and hosts", func(t *testing.T) {
		t.Parallel()
		invalidInputs := []string{
			"",
			"   ",
			"https://example.com/sub.yaml",
			"file://remote-host/etc/hosts",
			"file://",
		}
		for _, in := range invalidInputs {
			if _, err := NormalizeLocalPath(in); !errors.Is(err, ErrInvalidLocalPath) {
				t.Fatalf("NormalizeLocalPath(%q) err = %v, want %v", in, err, ErrInvalidLocalPath)
			}
		}
	})

	readCases := []struct {
		name    string
		path    string
		wantErr error
	}{
		{name: "plain path", path: validFile},
		{name: "file uri with space", path: fileURI},
		{name: "missing file", path: filepath.Join(tmpDir, "missing.yaml"), wantErr: os.ErrNotExist},
		{name: "directory rejected", path: tmpDir, wantErr: ErrInvalidLocalPath},
		{name: "empty file rejected", path: emptyFile, wantErr: ErrEmptyPayload},
		{name: "oversized file rejected", path: oversizedFile, wantErr: ErrPayloadTooLarge},
	}

	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data, err := ReadLocalFile(tc.path)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ReadLocalFile(%q) err = %v, want %v", tc.path, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadLocalFile(%q) unexpected err = %v", tc.path, err)
			}
			if !bytes.Equal(data, validContent) {
				t.Fatalf("ReadLocalFile(%q) = %q, want %q", tc.path, string(data), string(validContent))
			}
		})
	}
}

func TestParseSubscriptionUserInfoAndFetchWithOptions(t *testing.T) {
	t.Parallel()

	t.Run("parse subscription userinfo header", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name   string
			header string
			want   *UserInfo
		}{
			{
				name:   "full header",
				header: "upload=1024; download=2048; total=10737418240; expire=1767225600",
				want:   &UserInfo{Upload: 1024, Download: 2048, Total: 10737418240, Expire: 1767225600},
			},
			{
				name:   "mixed case and partial fields",
				header: "Download=500; TOTAL=1000; ignored=abc",
				want:   &UserInfo{Download: 500, Total: 1000},
			},
			{
				name:   "empty header",
				header: "",
				want:   nil,
			},
			{
				name:   "invalid values only",
				header: "upload=-1; total=notanumber",
				want:   nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := ParseSubscriptionUserInfo(tc.header)
				if tc.want == nil {
					if got != nil {
						t.Fatalf("ParseSubscriptionUserInfo(%q) = %+v, want nil", tc.header, got)
					}
					return
				}
				if got == nil || *got != *tc.want {
					t.Fatalf("ParseSubscriptionUserInfo(%q) = %+v, want %+v", tc.header, got, tc.want)
				}
			})
		}
	})

	t.Run("fetch sends format user-agent and parses userinfo", func(t *testing.T) {
		t.Parallel()

		var gotUA string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotUA = r.Header.Get("User-Agent")
			w.Header().Set("Subscription-Userinfo", "upload=11; download=22; total=33; expire=44")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("payload"))
		}))
		defer srv.Close()

		fetcher := NewFetcher(nil)
		opts := FetchOptions{
			URL:       srv.URL,
			UserAgent: UserAgentForFormat(FormatSingBox),
		}
		resp, err := fetcher.FetchWithOptions(context.Background(), opts)
		if err != nil {
			t.Fatalf("FetchWithOptions error = %v", err)
		}
		if gotUA != UserAgentSingBox {
			t.Fatalf("User-Agent = %q, want %q", gotUA, UserAgentSingBox)
		}
		if resp.UserInfo == nil || resp.UserInfo.Upload != 11 || resp.UserInfo.Download != 22 || resp.UserInfo.Total != 33 || resp.UserInfo.Expire != 44 {
			t.Fatalf("UserInfo = %+v, want 11/22/33/44", resp.UserInfo)
		}
		if UserAgentForFormat(FormatAuto) != UserAgentClashMeta || UserAgentForFormat(FormatClash) != UserAgentClashMeta {
			t.Fatalf("expected clash.meta UA for auto/clash formats")
		}
	})
}
