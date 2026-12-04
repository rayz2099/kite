package subscription

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
