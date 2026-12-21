package profile

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/rule"
)

const universalKiteJSON = `{
  "outbounds": [
    {
      "tag": "proxy-out",
      "type": "selector",
      "outbounds": ["url-test-out", "direct-out", "hk-01"],
      "interrupt_exist_connections": true
    },
    {
      "tag": "url-test-out",
      "type": "urltest",
      "outbounds": ["hk-01"],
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
      "tag": "hk-01",
      "type": "shadowsocks",
      "server": "hk.example.com",
      "server_port": 8388,
      "method": "aes-256-gcm",
      "password": "secret"
    }
  ]
}`

func TestIsMinimalSingBoxConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "universal outbounds-only kite json",
			raw:  universalKiteJSON,
			want: true,
		},
		{
			name: "native config with inbounds and route but without optional dns",
			raw:  `{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct-out"}],"route":{"final":"direct-out"}}`,
			want: false,
		},
		{
			name: "missing inbounds only",
			raw:  `{"dns":{"servers":[]},"outbounds":[{"type":"direct","tag":"direct-out"}],"route":{"final":"direct-out"}}`,
			want: true,
		},
		{
			name: "missing route only",
			raw:  `{"dns":{"servers":[]},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct-out"}]}`,
			want: true,
		},
		{
			name: "full native sing-box config",
			raw:  `{"dns":{"servers":[]},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct-out"}],"route":{"final":"direct-out"}}`,
			want: false,
		},
		{
			name: "missing outbounds",
			raw:  `{"inbounds":[],"route":{"final":"direct-out"}}`,
			want: false,
		},
		{
			name: "invalid json",
			raw:  `{not-json`,
			want: false,
		},
		{
			name: "empty input",
			raw:  ``,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := IsMinimalSingBoxConfig([]byte(tc.raw))
			if got != tc.want {
				t.Fatalf("IsMinimalSingBoxConfig(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestSynthesizeMinimalUniversalConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		platform        string
		tunEnabled      bool
		sysProxyEnabled bool
		wantSysProxy    bool
		allowLAN        bool
		wantListen      string
		mixedPort       int
		mode            string
	}{
		{
			name:            "darwin with tun and system proxy",
			platform:        "darwin",
			tunEnabled:      true,
			sysProxyEnabled: true,
			wantSysProxy:    true,
			allowLAN:        true,
			wantListen:      "0.0.0.0",
			mixedPort:       2088,
			mode:            "global",
		},
		{
			name:            "windows without tun",
			platform:        "windows",
			tunEnabled:      false,
			sysProxyEnabled: true,
			wantSysProxy:    true,
			allowLAN:        false,
			wantListen:      "127.0.0.1",
			mixedPort:       7890,
			mode:            "rule",
		},
		{
			name:            "linux with tun forces core system proxy off",
			platform:        "linux",
			tunEnabled:      true,
			sysProxyEnabled: true,
			wantSysProxy:    false,
			allowLAN:        false,
			wantListen:      "127.0.0.1",
			mixedPort:       1088,
			mode:            "direct",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dataDir := t.TempDir()
			opts := SynthOptions{
				Platform:           tc.platform,
				TUNEnabled:         tc.tunEnabled,
				SystemProxyEnabled: tc.sysProxyEnabled,
				AllowLAN:           tc.allowLAN,
				MixedPort:          tc.mixedPort,
				Mode:               tc.mode,
				DataDir:            dataDir,
				NativeConfig:       []byte(universalKiteJSON),
			}

			out, err := Synthesize(opts)
			if err != nil {
				t.Fatalf("Synthesize(%s): %v", tc.platform, err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}

			// 校验 outbounds 完整保留自通用 kite.json。
			outbounds, ok := doc["outbounds"].([]any)
			if !ok || len(outbounds) != 5 {
				t.Fatalf("outbounds len = %d, want 5", len(outbounds))
			}

			// 校验 inbounds 与 TUN 开关、本地覆盖一致。
			inbounds, ok := doc["inbounds"].([]any)
			if !ok || len(inbounds) == 0 {
				t.Fatalf("expected non-empty inbounds on %s", tc.platform)
			}
			var hasTUN bool
			var mixed map[string]any
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				if obj["type"] == "tun" {
					hasTUN = true
				}
				if obj["type"] == "mixed" {
					mixed = obj
				}
			}
			if hasTUN != tc.tunEnabled {
				t.Fatalf("hasTUN = %v, want %v", hasTUN, tc.tunEnabled)
			}
			if mixed == nil {
				t.Fatalf("missing mixed inbound")
			}
			if mixed["listen"] != tc.wantListen {
				t.Fatalf("mixed listen = %v, want %q", mixed["listen"], tc.wantListen)
			}
			if int(mixed["listen_port"].(float64)) != tc.mixedPort {
				t.Fatalf("mixed listen_port = %v, want %d", mixed["listen_port"], tc.mixedPort)
			}
			if mixed["set_system_proxy"] != tc.wantSysProxy {
				t.Fatalf("mixed set_system_proxy = %v, want %v", mixed["set_system_proxy"], tc.wantSysProxy)
			}

			// 校验 Kite 分流 DNS 与路由规则均已自动生成且包含 rule_set。
			dnsObj, ok := doc["dns"].(map[string]any)
			if !ok || dnsObj["final"] != dns.ServerTagRemote {
				t.Fatalf("unexpected dns section: %#v", doc["dns"])
			}
			if _, hasDeprecated := dnsObj["independent_cache"]; hasDeprecated {
				t.Fatalf("dns must not emit deprecated independent_cache on %s", tc.platform)
			}
			routeObj, ok := doc["route"].(map[string]any)
			if !ok || routeObj["final"] != rule.OutboundProxy {
				t.Fatalf("unexpected route section: %#v", doc["route"])
			}
			ruleSets, ok := routeObj["rule_set"].([]any)
			if !ok || len(ruleSets) < 2 {
				t.Fatalf("expected template rule_set to be preserved, got %#v", routeObj["rule_set"])
			}

			// 校验 experimental 本地覆盖（Mode 与 DataDir）。
			exp := doc["experimental"].(map[string]any)
			clashAPI := exp["clash_api"].(map[string]any)
			if clashAPI["default_mode"] != tc.mode {
				t.Fatalf("default_mode = %v, want %q", clashAPI["default_mode"], tc.mode)
			}
			cacheFile := exp["cache_file"].(map[string]any)
			wantCache := filepath.Join(dataDir, defaultCacheFileName)
			if cacheFile["path"] != wantCache {
				t.Fatalf("cache_file.path = %v, want %q", cacheFile["path"], wantCache)
			}
		})
	}
}

func TestSynthesizePlatformTUNAndDNS(t *testing.T) {
	t.Parallel()

	sampleNodes := []map[string]any{
		{
			"type":        "shadowsocks",
			"tag":         "hk-01",
			"server":      "hk.example.com",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "secret",
		},
	}

	tests := []struct {
		name             string
		platform         string
		nativeConfig     []byte
		wantAutoRedirect bool
	}{
		{
			name:             "linux node list enables auto_redirect",
			platform:         "linux",
			wantAutoRedirect: true,
		},
		{
			name:             "linux minimal native enables auto_redirect",
			platform:         "linux",
			nativeConfig:     []byte(universalKiteJSON),
			wantAutoRedirect: true,
		},
		{
			name:             "darwin node list omits auto_redirect",
			platform:         "darwin",
			wantAutoRedirect: false,
		},
		{
			name:             "windows node list omits auto_redirect",
			platform:         "windows",
			wantAutoRedirect: false,
		},
		{
			name:             "windows minimal native omits auto_redirect",
			platform:         "windows",
			nativeConfig:     []byte(universalKiteJSON),
			wantAutoRedirect: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := SynthOptions{
				Platform:     tc.platform,
				TUNEnabled:   true,
				DataDir:      t.TempDir(),
				NativeConfig: tc.nativeConfig,
			}
			if len(tc.nativeConfig) == 0 {
				opts.Nodes = sampleNodes
			}

			out, err := Synthesize(opts)
			if err != nil {
				t.Fatalf("Synthesize(%s): %v", tc.name, err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			var tunInbound map[string]any
			for _, item := range doc["inbounds"].([]any) {
				obj, _ := item.(map[string]any)
				if obj["type"] == "tun" {
					tunInbound = obj
					break
				}
			}
			if tunInbound == nil {
				t.Fatalf("missing tun inbound")
			}

			gotAutoRedirect, hasAutoRedirect := tunInbound["auto_redirect"]
			if tc.wantAutoRedirect {
				if !hasAutoRedirect || gotAutoRedirect != true {
					t.Fatalf("tun-in.auto_redirect = %v (%v), want true", gotAutoRedirect, hasAutoRedirect)
				}
			} else if hasAutoRedirect {
				t.Fatalf("non-linux tun-in must omit auto_redirect, got %v", gotAutoRedirect)
			}

			rawExclude, _ := tunInbound["route_exclude_address"].([]any)
			exclude := make([]string, 0, len(rawExclude))
			for _, entry := range rawExclude {
				if s, ok := entry.(string); ok {
					exclude = append(exclude, s)
				}
			}
			if !slices.Equal(exclude, []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}) {
				t.Fatalf("route_exclude_address = %v, want Tailscale CIDRs only", exclude)
			}

			dnsObj := doc["dns"].(map[string]any)
			if _, hasDeprecated := dnsObj["independent_cache"]; hasDeprecated {
				t.Fatalf("dns must not contain deprecated independent_cache")
			}
		})
	}
}

func TestSynthesizeVPNCompatAndExcludes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		vpnCompat    bool
		customCIDRs  []string
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "vpn compat enabled excludes tailscale rfc1918 and bare ip",
			vpnCompat:    true,
			customCIDRs:  []string{"10.252.2.2"},
			wantContains: []string{"100.64.0.0/10", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "10.252.2.2/32"},
		},
		{
			name:         "vpn compat disabled keeps tailscale and custom cidr only",
			vpnCompat:    false,
			customCIDRs:  []string{"198.51.100.0/24"},
			wantContains: []string{"100.64.0.0/10", "198.51.100.0/24"},
			wantAbsent:   []string{"10.0.0.0/8", "192.168.0.0/16"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Synthesize(SynthOptions{
				Platform:        "windows",
				TUNEnabled:      true,
				VPNCompat:       tc.vpnCompat,
				VPNExcludeCIDRs: tc.customCIDRs,
				DataDir:         t.TempDir(),
				NativeConfig:    []byte(universalKiteJSON),
			})
			if err != nil {
				t.Fatalf("Synthesize: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			var exclude []string
			for _, item := range doc["inbounds"].([]any) {
				obj, _ := item.(map[string]any)
				if obj["type"] == "tun" {
					for _, raw := range obj["route_exclude_address"].([]any) {
						if s, ok := raw.(string); ok {
							exclude = append(exclude, s)
						}
					}
					break
				}
			}

			for _, want := range tc.wantContains {
				if !slices.Contains(exclude, want) {
					t.Fatalf("route_exclude_address = %v, missing %s", exclude, want)
				}
			}
			for _, absent := range tc.wantAbsent {
				if slices.Contains(exclude, absent) {
					t.Fatalf("route_exclude_address = %v, must omit %s when VPNCompat=false", exclude, absent)
				}
			}
		})
	}
}

func TestSynthesizeCustomRulesSyncDNSAndRoute(t *testing.T) {
	t.Parallel()

	ruleCfg := rule.DefaultConfig()
	ruleCfg.CustomRules = []rule.CustomRule{
		{ID: "r1", Enabled: true, MatchType: rule.MatchDomain, Value: "sssss2a.jouriva.com", Action: rule.ActionDirect},
		{ID: "r2", Enabled: true, MatchType: rule.MatchDomainSuffix, Value: ".example.org", Action: rule.ActionProxy},
		{ID: "r3", Enabled: false, MatchType: rule.MatchDomain, Value: "disabled.example.com", Action: rule.ActionDirect},
		{ID: "r4", Enabled: true, MatchType: rule.MatchIPCIDR, Value: "203.0.113.0/24", Action: rule.ActionDirect},
	}
	dnsCfg := dns.DefaultConfig()

	out, err := Synthesize(SynthOptions{
		Platform:     "darwin",
		TUNEnabled:   true,
		UseKiteRules: true,
		RuleConfig:   &ruleCfg,
		DNSConfig:    &dnsCfg,
		DataDir:      t.TempDir(),
		NativeConfig: []byte(universalKiteJSON),
	})
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	routeRules := doc["route"].(map[string]any)["rules"].([]any)
	dnsRules := doc["dns"].(map[string]any)["rules"].([]any)

	hasRule := func(rules []any, key, wantVal, outKey, wantOut string) bool {
		for _, raw := range rules {
			m := raw.(map[string]any)
			if m[outKey] != wantOut {
				continue
			}
			items, _ := m[key].([]any)
			for _, v := range items {
				if v == wantVal {
					return true
				}
			}
		}
		return false
	}

	if !hasRule(routeRules, "domain", "sssss2a.jouriva.com", "outbound", rule.OutboundDirect) {
		t.Fatalf("route.rules missing direct domain rule for sssss2a.jouriva.com")
	}
	if !hasRule(routeRules, "domain_suffix", "example.org", "outbound", rule.OutboundProxy) {
		t.Fatalf("route.rules missing proxy domain_suffix rule for example.org")
	}
	if !hasRule(dnsRules, "domain", "sssss2a.jouriva.com", "server", dns.ServerTagDirect) {
		t.Fatalf("dns.rules missing direct-dns domain rule for sssss2a.jouriva.com")
	}
	if !hasRule(dnsRules, "domain_suffix", "example.org", "server", dns.ServerTagRemote) {
		t.Fatalf("dns.rules missing remote-dns domain_suffix rule for example.org")
	}
	if hasRule(dnsRules, "domain", "disabled.example.com", "server", dns.ServerTagDirect) {
		t.Fatalf("dns.rules must omit disabled custom rule")
	}
}
