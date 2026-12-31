package router

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestSynthesizeConfig(t *testing.T) {
	t.Parallel()

	boolTrue := true
	minimalSub := []byte(`{
		"outbounds": [
			{"tag": "proxy-out", "type": "selector", "outbounds": ["url-test-out", "direct-out", "node-a"]},
			{"tag": "url-test-out", "type": "urltest", "outbounds": ["node-a"]},
			{"tag": "direct-out", "type": "direct"},
			{"tag": "node-a", "type": "shadowsocks", "server": "1.2.3.4", "server_port": 443, "method": "aes-128-gcm", "password": "pw"}
		]
	}`)

	tests := []struct {
		name               string
		cfg                Config
		sub                []byte
		wantType           string
		wantTag            string
		wantListen         string
		wantDNSInListen    string
		forbidInType       string
		wantFakeIP         bool
		wantDirectSuffixes []string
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
			sub:             minimalSub,
			wantType:        "tproxy",
			wantTag:         tproxyInTag,
			wantListen:      "127.0.0.1",
			wantDNSInListen: "127.0.0.1",
			forbidInType:    "redirect",
			wantFakeIP:      true,
		},
		{
			name: "redirect mode defaults to fakeip disabled for legacy kernel",
			cfg: Config{
				SubURL:     "https://file.linran.top/singbox/kite.json",
				DataDir:    "/data/kite",
				TProxyPort: 7893,
				DNSPort:    1053,
				MixedPort:  1088,
				Mode:       "rule",
				ProxyMode:  ProxyModeRedirect,
			},
			sub:             minimalSub,
			wantType:        "redirect",
			wantTag:         redirectInTag,
			wantListen:      "0.0.0.0",
			wantDNSInListen: "127.0.0.1",
			forbidInType:    "tproxy",
			wantFakeIP:      false,
		},
		{
			name: "redirect mode with ap bridge dns hijack and explicit fakeip",
			cfg: Config{
				SubURL:        "https://file.linran.top/singbox/kite.json",
				DataDir:       "/data/kite",
				TProxyPort:    7893,
				DNSPort:       1053,
				MixedPort:     1088,
				Mode:          "rule",
				ProxyMode:     ProxyModeRedirect,
				BridgeInIface: "wl+",
				HijackDNS:     true,
				FakeIPEnabled: &boolTrue,
			},
			sub:             minimalSub,
			wantType:        "redirect",
			wantTag:         redirectInTag,
			wantListen:      "0.0.0.0",
			wantDNSInListen: "0.0.0.0",
			forbidInType:    "tproxy",
			wantFakeIP:      true,
		},
		{
			name: "direct domain suffixes normalized and wired to route and dns",
			cfg: Config{
				SubURL:               "https://file.linran.top/singbox/kite.json",
				DataDir:              "/data/kite",
				TProxyPort:           7893,
				DNSPort:              1053,
				MixedPort:            1088,
				Mode:                 "rule",
				ProxyMode:            ProxyModeRedirect,
				DirectDomainSuffixes: []string{" .Lab.Jouriva.COM ", "lab.jouriva.com"},
			},
			sub:                minimalSub,
			wantType:           "redirect",
			wantTag:            redirectInTag,
			wantListen:         "0.0.0.0",
			wantDNSInListen:    "127.0.0.1",
			forbidInType:       "tproxy",
			wantFakeIP:         false,
			wantDirectSuffixes: []string{"lab.jouriva.com"},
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

			// 验证入站包含目标透明代理入站与 dns-in，且不含禁用入站与 tun-in。
			inbounds, _ := doc["inbounds"].([]any)
			var hasTarget, hasDNSIn, hasTUN, hasForbidden bool
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				inType, _ := obj["type"].(string)
				if inType == tc.wantType {
					if obj["tag"] != tc.wantTag {
						t.Fatalf("%s inbound tag = %v, want %s", tc.wantType, obj["tag"], tc.wantTag)
					}
					if obj["listen"] != tc.wantListen {
						t.Fatalf("%s inbound listen = %v, want %s", tc.wantType, obj["listen"], tc.wantListen)
					}
					hasTarget = true
				}
				if inType == tc.forbidInType {
					hasForbidden = true
				}
				if inType == "direct" && obj["tag"] == dnsInTag {
					if obj["listen"] != tc.wantDNSInListen {
						t.Fatalf("dns-in listen = %v, want %s", obj["listen"], tc.wantDNSInListen)
					}
					hasDNSIn = true
				}
				if inType == "tun" {
					hasTUN = true
				}
			}
			if !hasTarget || !hasDNSIn || hasTUN || hasForbidden {
				t.Fatalf("unexpected inbounds: target=%v dnsIn=%v tun=%v forbidden=%v", hasTarget, hasDNSIn, hasTUN, hasForbidden)
			}

			// 验证 default_mark = 255 防回环，且前置 hijack-dns 与对应入站的 sniff 规则。
			route, _ := doc["route"].(map[string]any)
			if gotMark, _ := route["default_mark"].(float64); int(gotMark) != DefaultFWMark {
				t.Fatalf("route.default_mark = %v, want %d", route["default_mark"], DefaultFWMark)
			}
			rules, _ := route["rules"].([]any)
			var hasSniff bool
			for _, item := range rules {
				obj, _ := item.(map[string]any)
				if obj["action"] != "sniff" {
					continue
				}
				inList, _ := obj["inbound"].([]any)
				for _, tag := range inList {
					if tag == tc.wantTag {
						hasSniff = true
					}
				}
			}
			if !hasSniff {
				t.Fatalf("missing sniff rule for inbound %q", tc.wantTag)
			}

			// 验证 FakeIP 开关、单标签裸主机名分流、AAAA 屏蔽与 store_fakeip 同步。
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
			if foundFakeIP != tc.wantFakeIP {
				t.Fatalf("foundFakeIP = %v, want %v", foundFakeIP, tc.wantFakeIP)
			}

			dnsRules, _ := dnsObj["rules"].([]any)
			var hasBareHostRule, hasAAAABlock, hasFakeIPRule bool
			for _, item := range dnsRules {
				obj, _ := item.(map[string]any)
				if regexes := toStringSlice(obj["domain_regex"]); slices.Contains(regexes, "^[^.]+$") && obj["server"] == "system-dns" {
					hasBareHostRule = true
				}
				if qtypes := toStringSlice(obj["query_type"]); slices.Contains(qtypes, "AAAA") && obj["action"] == "predefined" && obj["rcode"] == "NOERROR" {
					hasAAAABlock = true
				}
				if obj["server"] == fakeIPTag {
					hasFakeIPRule = true
				}
			}
			if !hasBareHostRule {
				t.Fatalf("missing bare hostname system-dns rule")
			}
			if !hasAAAABlock {
				t.Fatalf("missing AAAA predefined NOERROR rule")
			}
			if hasFakeIPRule != tc.wantFakeIP {
				t.Fatalf("hasFakeIPRule = %v, want %v", hasFakeIPRule, tc.wantFakeIP)
			}

			expObj, _ := doc["experimental"].(map[string]any)
			cacheFile, _ := expObj["cache_file"].(map[string]any)
			if gotStore, _ := cacheFile["store_fakeip"].(bool); gotStore != tc.wantFakeIP {
				t.Fatalf("cache_file.store_fakeip = %v, want %v", gotStore, tc.wantFakeIP)
			}

			for _, wantSuffix := range tc.wantDirectSuffixes {
				routeHits := 0
				for _, item := range rules {
					obj, _ := item.(map[string]any)
					if obj["outbound"] == "direct-out" && slices.Contains(toStringSlice(obj["domain_suffix"]), wantSuffix) {
						routeHits++
					}
				}
				if routeHits != 1 {
					t.Fatalf("route direct domain_suffix %q hits = %d, want 1", wantSuffix, routeHits)
				}
				dnsHits := 0
				for _, item := range dnsRules {
					obj, _ := item.(map[string]any)
					if obj["server"] == "direct-dns" && slices.Contains(toStringSlice(obj["domain_suffix"]), wantSuffix) {
						dnsHits++
					}
				}
				if dnsHits != 1 {
					t.Fatalf("dns direct domain_suffix %q hits = %d, want 1", wantSuffix, dnsHits)
				}
			}

			if _, hasMITM := doc["mitm"]; hasMITM {
				t.Fatalf("router config must not include mitm")
			}
		})
	}
}

func TestDefaultConfigTProxyAllUDP(t *testing.T) {
	t.Parallel()
	if DefaultConfig().TProxyAllUDP {
		t.Fatalf("DefaultConfig().TProxyAllUDP = true, want false")
	}
}

func toStringSlice(raw any) []string {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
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
