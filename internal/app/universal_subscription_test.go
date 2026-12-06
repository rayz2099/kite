package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/rayz2099/kite/internal/subscription"
)

const minimalUniversalSubJSON = `{
  "outbounds": [
    {
      "tag": "proxy-out",
      "type": "selector",
      "outbounds": ["url-test-out", "direct-out", "sg-01"],
      "interrupt_exist_connections": true
    },
    {
      "tag": "url-test-out",
      "type": "urltest",
      "outbounds": ["sg-01"],
      "url": "https://www.google.com/generate_204",
      "interval": "5m",
      "tolerance": 50
    },
    {
      "tag": "direct-out",
      "type": "direct"
    },
    {
      "tag": "internal-out",
      "type": "direct"
    },
    {
      "tag": "sg-01",
      "type": "shadowsocks",
      "server": "sg.example.com",
      "server_port": 8388,
      "method": "aes-256-gcm",
      "password": "secret"
    }
  ]
}`

const fullNativeSubJSON = `{
  "dns": {
    "servers": [
      {"tag": "local-dns", "type": "local"}
    ],
    "final": "local-dns"
  },
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}
  ],
  "outbounds": [
    {"tag": "direct-out", "type": "direct"}
  ],
  "route": {
    "final": "direct-out"
  }
}`

func TestMinimalSingBoxSubscriptionAutoEnablesKiteRules(t *testing.T) {
	t.Parallel()

	t.Run("import minimal universal kite json auto-enables UseKiteRules", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(minimalUniversalSubJSON))
		}))
		t.Cleanup(srv.Close)

		h := newTestHarness(t, subscription.NewFetcher(srv.Client()))
		ctx := context.Background()

		item, err := h.svc.AddSubscription(ctx, "kite-universal", srv.URL, "sing-box", false, "")
		if err != nil {
			t.Fatalf("AddSubscription: %v", err)
		}
		if !item.UseKiteRules {
			t.Fatalf("expected minimal sing-box subscription UseKiteRules=true, got false")
		}

		draftRaw, err := h.store.ReadDraft(item.ID)
		if err != nil {
			t.Fatalf("ReadDraft: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(draftRaw, &doc); err != nil {
			t.Fatalf("unmarshal draft: %v", err)
		}
		if _, ok := doc["inbounds"].([]any); !ok {
			t.Fatalf("expected synthesized draft to include inbounds")
		}
		if _, ok := doc["dns"].(map[string]any); !ok {
			t.Fatalf("expected synthesized draft to include dns")
		}
		if _, ok := doc["route"].(map[string]any); !ok {
			t.Fatalf("expected synthesized draft to include route")
		}
	})

	t.Run("refresh switching from full native to minimal auto-enables UseKiteRules when nil", func(t *testing.T) {
		t.Parallel()

		var serveMinimal atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if serveMinimal.Load() {
				_, _ = w.Write([]byte(minimalUniversalSubJSON))
				return
			}
			_, _ = w.Write([]byte(fullNativeSubJSON))
		}))
		t.Cleanup(srv.Close)

		h := newTestHarness(t, subscription.NewFetcher(srv.Client()))
		ctx := context.Background()

		item, err := h.svc.AddSubscription(ctx, "native-to-universal", srv.URL, "sing-box", false, "")
		if err != nil {
			t.Fatalf("AddSubscription: %v", err)
		}
		if item.UseKiteRules {
			t.Fatalf("expected full native sing-box subscription UseKiteRules=false initially")
		}

		serveMinimal.Store(true)
		refreshed, err := h.svc.RefreshSubscription(ctx, item.ID, false)
		if err != nil {
			t.Fatalf("RefreshSubscription: %v", err)
		}
		if !refreshed.UseKiteRules {
			t.Fatalf("expected UseKiteRules=true after refreshing minimal sing-box payload")
		}
	})
}
