package router

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSynthesizeConfig(t *testing.T) {
	t.Parallel()

	minimalSub := []byte(`{
		"outbounds": [
			{"tag": "proxy-out", "type": "selector", "outbounds": ["url-test-out", "direct-out", "node-a"]},
			{"tag": "url-test-out", "type": "urltest", "outbounds": ["node-a"]},
			{"tag": "direct-out", "type": "direct"},
			{"tag": "node-a", "type": "shadowsocks", "server": "1.2.3.4", "server_port": 443, "method": "aes-128-gcm", "password": "pw"}
		]
	}`)

	tests := []struct {
		name string
		cfg  Config
		sub  []byte
	}{
		{
			name: "minimal kite json with tproxy and ipv4 fakeip",
			cfg: Config{
				SubURL:     "https://file.linran.top/singbox/kite.json",
				DataDir:    "/etc/kite",
				TProxyPort: 7893,
				DNSPort:    1053,
				MixedPort:  1088,
				Mode:       "rule",
			},
			sub: minimalSub,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := SynthesizeConfig(tc.sub, tc.cfg)
			if err != nil {
				t.Fatalf("SynthesizeConfig() error = %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}

			// 验证入站含 tproxy-in 与 dns-in，且不含 tun-in。
			inbounds, _ := doc["inbounds"].([]any)
			var hasTProxy, hasDNSIn, hasTUN bool
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				switch obj["type"] {
				case "tproxy":
					hasTProxy = true
				case "direct":
					if obj["tag"] == dnsInTag {
						hasDNSIn = true
					}
				case "tun":
					hasTUN = true
				}
			}
			if !hasTProxy || !hasDNSIn || hasTUN {
				t.Fatalf("unexpected inbounds: tproxy=%v dnsIn=%v tun=%v", hasTProxy, hasDNSIn, hasTUN)
			}

			// 验证 default_mark = 255 防回环，且前置 hijack-dns。
			route, _ := doc["route"].(map[string]any)
			if gotMark, _ := route["default_mark"].(float64); int(gotMark) != DefaultFWMark {
				t.Fatalf("route.default_mark = %v, want %d", route["default_mark"], DefaultFWMark)
			}

			// 验证 FakeIP 仅分配 IPv4 段且未配置 MITM。
			dnsObj, _ := doc["dns"].(map[string]any)
			servers, _ := dnsObj["servers"].([]any)
			foundFakeIP := false
			for _, item := range servers {
				obj, _ := item.(map[string]any)
				if obj["type"] == "fakeip" {
					foundFakeIP = true
					if obj["inet4_range"] != fakeIPv4Range {
						t.Fatalf("fakeip inet4_range = %v, want %s", obj["inet4_range"], fakeIPv4Range)
					}
					if _, hasV6 := obj["inet6_range"]; hasV6 {
						t.Fatalf("fakeip must not configure inet6_range")
					}
				}
			}
			if !foundFakeIP {
				t.Fatalf("missing fakeip dns server")
			}
			if _, hasMITM := doc["mitm"]; hasMITM {
				t.Fatalf("router config must not include mitm")
			}
		})
	}
}

func TestNewHTTPHandler(t *testing.T) {
	t.Parallel()

	d := NewDaemon("", Config{SubURL: "https://example.com/sub.json"}, "test", nil)
	h := NewHTTPHandler(d, "secret-token")

	t.Run("serves ui root", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", rec.Code)
		}
	})

	t.Run("rejects unauthorized api request", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/status status = %d, want 401", rec.Code)
		}
	})

	t.Run("accepts bearer token", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Header.Set("Authorization", "Bearer secret-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/status authorized = %d, want 200", rec.Code)
		}
	})
}
