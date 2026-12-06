package profile

import (
	"encoding/json"
	"testing"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/rule"
)

func TestSynthesizeKiteRulesDomainResolversExistInDNSServers(t *testing.T) {
	t.Parallel()

	ruleCfg := rule.DefaultConfig()
	dnsCfg := dns.DefaultConfig()
	ruleSets := []map[string]any{
		{"type": "local", "tag": "geoip-cn", "format": "binary", "path": "/tmp/geoip-cn.srs"},
		{"type": "local", "tag": "geosite-cn", "format": "binary", "path": "/tmp/geosite-cn.srs"},
	}
	sampleNodes := []map[string]any{
		{
			"type":        "shadowsocks",
			"tag":         "HK-01",
			"server":      "hk.example.com",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "pw",
		},
	}

	nativeWithLegacyResolvers := []byte(`{
		"dns": {
			"servers": [
				{"tag": "system-dns", "type": "local"},
				{"tag": "default-cn-dns", "type": "udp", "server": "114.114.114.114"},
				{"tag": "default-out-dns", "type": "https", "server": "8.8.8.8"}
			],
			"final": "default-out-dns"
		},
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}
		],
		"outbounds": [
			{
				"type": "direct",
				"tag": "direct-out",
				"domain_resolver": {
					"server": "default-cn-dns",
					"strategy": "ipv4_only"
				}
			},
			{
				"type": "direct",
				"tag": "legacy-str-direct",
				"domain_resolver": "default-cn-dns"
			},
			{
				"type": "direct",
				"tag": "legacy-str-remote",
				"domain_resolver": "default-out-dns"
			},
			{
				"type": "direct",
				"tag": "legacy-obj-remote",
				"domain_resolver": {
					"server": "default-out-dns",
					"strategy": "prefer_ipv4"
				}
			},
			{
				"type": "direct",
				"tag": "internal-out",
				"domain_resolver": {
					"server": "system-dns",
					"strategy": "ipv4_only"
				}
			},
			{
				"type": "shadowsocks",
				"tag": "JP-01",
				"server": "jp.example.com",
				"server_port": 8388,
				"method": "aes-256-gcm",
				"password": "pw"
			}
		],
		"route": {"final": "direct-out", "rules": []}
	}`)

	tests := []struct {
		name          string
		opts          SynthOptions
		wantResolvers map[string]string
	}{
		{
			name: "darwin template with UseKiteRules",
			opts: SynthOptions{
				Platform:     "darwin",
				TUNEnabled:   true,
				Nodes:        sampleNodes,
				UseKiteRules: true,
				RuleConfig:   &ruleCfg,
				DNSConfig:    &dnsCfg,
				RuleSets:     ruleSets,
			},
			wantResolvers: map[string]string{
				"direct-out":   dns.ServerTagDirect,
				"internal-out": dns.ServerTagSystem,
			},
		},
		{
			name: "windows template with UseKiteRules",
			opts: SynthOptions{
				Platform:     "windows",
				TUNEnabled:   true,
				Nodes:        sampleNodes,
				UseKiteRules: true,
				RuleConfig:   &ruleCfg,
				DNSConfig:    &dnsCfg,
				RuleSets:     ruleSets,
			},
			wantResolvers: map[string]string{
				"direct-out":   dns.ServerTagDirect,
				"internal-out": dns.ServerTagSystem,
			},
		},
		{
			name: "linux template with UseKiteRules",
			opts: SynthOptions{
				Platform:     "linux",
				TUNEnabled:   true,
				Nodes:        sampleNodes,
				UseKiteRules: true,
				RuleConfig:   &ruleCfg,
				DNSConfig:    &dnsCfg,
				RuleSets:     ruleSets,
			},
			wantResolvers: map[string]string{
				"direct-out":   dns.ServerTagDirect,
				"internal-out": dns.ServerTagSystem,
			},
		},
		{
			name: "linux template without UseKiteRules",
			opts: SynthOptions{
				Platform:     "linux",
				TUNEnabled:   true,
				Nodes:        sampleNodes,
				UseKiteRules: false,
			},
			wantResolvers: map[string]string{
				"direct-out":   dns.ServerTagDirect,
				"internal-out": dns.ServerTagSystem,
			},
		},
		{
			name: "native sing-box JSON with legacy default-cn-dns and default-out-dns resolvers",
			opts: SynthOptions{
				Platform:     "linux",
				TUNEnabled:   true,
				NativeConfig: nativeWithLegacyResolvers,
				UseKiteRules: true,
				RuleConfig:   &ruleCfg,
				DNSConfig:    &dnsCfg,
				RuleSets:     ruleSets,
			},
			wantResolvers: map[string]string{
				"direct-out":        dns.ServerTagDirect,
				"legacy-str-direct": dns.ServerTagDirect,
				"legacy-str-remote": dns.ServerTagRemote,
				"legacy-obj-remote": dns.ServerTagRemote,
				"internal-out":      dns.ServerTagSystem,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Synthesize(tc.opts)
			if err != nil {
				t.Fatalf("Synthesize() error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}

			serverTags := collectDNSServerTags(t, doc)
			outbounds, ok := doc["outbounds"].([]any)
			if !ok || len(outbounds) == 0 {
				t.Fatalf("expected non-empty outbounds")
			}

			gotResolvers := make(map[string]string, len(outbounds))
			for i, item := range outbounds {
				obj, ok := item.(map[string]any)
				if !ok {
					continue
				}
				tag, _ := obj["tag"].(string)
				resolverTag := extractDomainResolverTag(obj["domain_resolver"])
				if resolverTag == "" {
					continue
				}
				gotResolvers[tag] = resolverTag
				if !serverTags[resolverTag] {
					t.Errorf("outbound[%d] (%s) references missing domain_resolver %q; available dns.servers = %v", i, tag, resolverTag, serverTags)
				}
			}

			for outTag, wantResolver := range tc.wantResolvers {
				if got := gotResolvers[outTag]; got != wantResolver {
					t.Errorf("outbound %q domain_resolver = %q, want %q", outTag, got, wantResolver)
				}
			}
		})
	}
}

func collectDNSServerTags(t *testing.T, doc map[string]any) map[string]bool {
	t.Helper()

	dnsObj, ok := doc["dns"].(map[string]any)
	if !ok {
		t.Fatalf("missing dns object in config")
	}
	servers, ok := dnsObj["servers"].([]any)
	if !ok || len(servers) == 0 {
		t.Fatalf("missing dns.servers in config")
	}
	tags := make(map[string]bool, len(servers))
	for _, item := range servers {
		srv, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag, ok := srv["tag"].(string); ok && tag != "" {
			tags[tag] = true
		}
	}
	return tags
}

func extractDomainResolverTag(raw any) string {
	switch val := raw.(type) {
	case string:
		return val
	case map[string]any:
		srv, _ := val["server"].(string)
		return srv
	default:
		return ""
	}
}
