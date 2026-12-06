package profile

import (
	"encoding/json"
	"path/filepath"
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
