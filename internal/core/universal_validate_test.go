package core

import (
	"context"
	"encoding/json"
	"net"
	"testing"

	"github.com/rayz2099/kite/internal/profile"
)

const universalKiteConfigJSON = `{
  "outbounds": [
    {
      "tag": "proxy-out",
      "type": "selector",
      "outbounds": ["url-test-out", "direct-out", "demo-hk-01"],
      "interrupt_exist_connections": true
    },
    {
      "tag": "url-test-out",
      "type": "urltest",
      "outbounds": ["demo-hk-01"],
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
      "tag": "demo-hk-01",
      "type": "shadowsocks",
      "server": "hk.example.com",
      "server_port": 8388,
      "method": "aes-256-gcm",
      "password": "secret"
    }
  ]
}`

func TestManagerValidateUniversalKiteConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		platform   string
		tunEnabled bool
	}{
		{name: "darwin tun on", platform: "darwin", tunEnabled: true},
		{name: "darwin tun off", platform: "darwin", tunEnabled: false},
		{name: "windows tun on", platform: "windows", tunEnabled: true},
		{name: "windows tun off", platform: "windows", tunEnabled: false},
		{name: "linux tun on", platform: "linux", tunEnabled: true},
		{name: "linux tun off", platform: "linux", tunEnabled: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := profile.SynthOptions{
				Platform:     tc.platform,
				TUNEnabled:   tc.tunEnabled,
				MixedPort:    1088,
				Mode:         "rule",
				DataDir:      t.TempDir(),
				NativeConfig: []byte(universalKiteConfigJSON),
			}
			synthesized, err := profile.Synthesize(opts)
			if err != nil {
				t.Fatalf("Synthesize(%s): %v", tc.name, err)
			}

			mgr := New(nil)
			ctx := t.Context()
			if err := mgr.Validate(ctx, synthesized); err != nil {
				t.Fatalf("Manager.Validate(%s) failed: %v", tc.name, err)
			}
		})
	}
}

func TestManagerStartUniversalKiteConfig(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	mixedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	opts := profile.SynthOptions{
		Platform:     "linux",
		TUNEnabled:   false,
		MixedPort:    mixedPort,
		Mode:         "rule",
		DataDir:      t.TempDir(),
		NativeConfig: []byte(universalKiteConfigJSON),
		RuleSets: []map[string]any{
			{
				"type":  "inline",
				"tag":   "geosite-cn",
				"rules": []any{map[string]any{"domain_suffix": []string{"cn"}}},
			},
			{
				"type":  "inline",
				"tag":   "geoip-cn",
				"rules": []any{map[string]any{"ip_cidr": []string{"223.5.5.0/24"}}},
			},
		},
	}
	synthesized, err := profile.Synthesize(opts)
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}

	// 清空 external_controller 避免与并发单测抢占 127.0.0.1:19090。
	var doc map[string]any
	if err := json.Unmarshal(synthesized, &doc); err != nil {
		t.Fatalf("unmarshal synthesized: %v", err)
	}
	if exp, ok := doc["experimental"].(map[string]any); ok {
		if clashAPI, ok := exp["clash_api"].(map[string]any); ok {
			clashAPI["external_controller"] = ""
		}
	}
	cfgBytes, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal test config: %v", err)
	}

	mgr := New(nil)
	ctx := t.Context()
	if err := mgr.Start(ctx, "universal-test", cfgBytes); err != nil {
		t.Fatalf("Manager.Start(universal kite config) failed: %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Stop(context.Background())
	})
}
