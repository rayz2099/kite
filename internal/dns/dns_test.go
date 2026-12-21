package dns

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	if cfg.DirectServer != DefaultDirectServer {
		t.Fatalf("DirectServer = %q, want %q", cfg.DirectServer, DefaultDirectServer)
	}
	if cfg.RemoteServer != DefaultRemoteServer {
		t.Fatalf("RemoteServer = %q, want %q", cfg.RemoteServer, DefaultRemoteServer)
	}
	if cfg.Strategy != StrategyPreferIPv4 {
		t.Fatalf("Strategy = %q, want %q", cfg.Strategy, StrategyPreferIPv4)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() unexpected error: %v", err)
	}
}

func TestConfigNormalizeAndValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     Config
		wantErr error
	}{
		{
			name: "valid DoH and IPv6 host",
			cfg: Config{
				DirectServer: " https://doh.pub/dns-query ",
				RemoteServer: " https://dns.google/dns-query ",
				Strategy:     " IPv4_Only ",
				Hosts: []HostEntry{
					{Domain: " Dev.Local. ", IP: " 127.0.0.1 "},
					{Domain: "ipv6.local", IP: "::1"},
				},
			},
		},
		{
			name: "valid plain IP and udp scheme",
			cfg: Config{
				DirectServer: "223.5.5.5",
				RemoteServer: "udp://8.8.8.8:53",
				Strategy:     StrategyPreferIPv6,
			},
		},
		{
			name: "valid custom DoH with port and path",
			cfg: Config{
				DirectServer: "https://1.12.12.12:443/dns-query",
				RemoteServer: "https://dns.example.org:8443/resolve",
				Strategy:     StrategyPreferIPv4,
			},
		},
		{
			name: "invalid empty direct server",
			cfg: Config{
				DirectServer: "",
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
			},
			wantErr: ErrInvalidServer,
		},
		{
			name: "invalid http scheme",
			cfg: Config{
				DirectServer: "http://doh.pub/dns-query",
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
			},
			wantErr: ErrInvalidServer,
		},
		{
			name: "invalid udp domain host",
			cfg: Config{
				DirectServer: "udp://dns.alidns.com:53",
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
			},
			wantErr: ErrInvalidServer,
		},
		{
			name: "invalid port range",
			cfg: Config{
				DirectServer: "114.114.114.114:70000",
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
			},
			wantErr: ErrInvalidServer,
		},
		{
			name: "invalid strategy",
			cfg: Config{
				DirectServer: DefaultDirectServer,
				RemoteServer: DefaultRemoteServer,
				Strategy:     "ipv6_only",
			},
			wantErr: ErrInvalidStrategy,
		},
		{
			name: "invalid host domain",
			cfg: Config{
				DirectServer: DefaultDirectServer,
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
				Hosts:        []HostEntry{{Domain: "bad/domain", IP: "1.2.3.4"}},
			},
			wantErr: ErrInvalidHostDomain,
		},
		{
			name: "invalid host ip",
			cfg: Config{
				DirectServer: DefaultDirectServer,
				RemoteServer: DefaultRemoteServer,
				Strategy:     StrategyPreferIPv4,
				Hosts:        []HostEntry{{Domain: "example.com", IP: "not-an-ip"}},
			},
			wantErr: ErrInvalidHostIP,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			norm := tc.cfg.Normalize()
			err := norm.Validate()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Validate() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
		})
	}
}

func TestStorePersistence(t *testing.T) {
	t.Parallel()

	t.Run("empty dir rejected", func(t *testing.T) {
		t.Parallel()
		_, err := NewStore("")
		if !errors.Is(err, ErrInvalidStoreDir) {
			t.Fatalf("NewStore error = %v, want %v", err, ErrInvalidStoreDir)
		}
	})

	t.Run("load default save and reload", func(t *testing.T) {
		t.Parallel()

		store, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		initial, err := store.Load()
		if err != nil {
			t.Fatalf("Load initial: %v", err)
		}
		if initial.DirectServer != DefaultDirectServer || initial.RemoteServer != DefaultRemoteServer {
			t.Fatalf("unexpected default config: %+v", initial)
		}

		input := Config{
			DirectServer: "223.5.5.5",
			RemoteServer: "https://cloudflare-dns.com/dns-query",
			Strategy:     StrategyIPv4Only,
			Hosts: []HostEntry{
				{Domain: "API.Local.", IP: "10.0.0.8"},
			},
		}
		saved, err := store.Save(input)
		if err != nil {
			t.Fatalf("Save: %v", err)
		}
		if saved.Hosts[0].Domain != "api.local" {
			t.Fatalf("expected normalized host domain, got %q", saved.Hosts[0].Domain)
		}

		loaded, err := store.Load()
		if err != nil {
			t.Fatalf("Load saved: %v", err)
		}
		if loaded.DirectServer != saved.DirectServer || loaded.RemoteServer != saved.RemoteServer || loaded.Strategy != saved.Strategy || !slices.Equal(loaded.Hosts, saved.Hosts) {
			t.Fatalf("reloaded config mismatch: got %+v want %+v", loaded, saved)
		}
	})

	t.Run("corrupt json returns error", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, dnsFileName), []byte("not-json"), 0o600); err != nil {
			t.Fatalf("write corrupt file: %v", err)
		}
		if _, err := store.Load(); err == nil {
			t.Fatalf("expected error on corrupt json")
		}
	})

	t.Run("concurrent save and load", func(t *testing.T) {
		t.Parallel()

		store, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := store.Save(DefaultConfig()); err != nil {
					t.Errorf("concurrent Save: %v", err)
				}
				if _, err := store.Load(); err != nil {
					t.Errorf("concurrent Load: %v", err)
				}
			}()
		}
		wg.Wait()
	})
}

func TestBuildDNSComplianceAndOrder(t *testing.T) {
	t.Parallel()

	t.Run("default DoH servers hosts and exact rule order", func(t *testing.T) {
		t.Parallel()

		cfg := DefaultConfig()
		cfg.Hosts = []HostEntry{
			{Domain: "app.internal", IP: "10.0.0.10"},
			{Domain: "app.internal", IP: "10.0.0.11"},
			{Domain: "db.internal", IP: "10.0.0.20"},
		}

		out := BuildDNS(BuildOptions{
			Config:          cfg,
			CNDirect:        true,
			AIProxy:         true,
			PrivateDirect:   true,
			AIProxySuffixes: []string{"openai.com", "anthropic.com"},
		})

		if _, hasDeprecated := out["independent_cache"]; hasDeprecated {
			t.Fatalf("sing-box 1.14+ must not emit deprecated independent_cache")
		}
		if out["final"] != ServerTagRemote {
			t.Fatalf("final = %v, want %q", out["final"], ServerTagRemote)
		}
		if out["strategy"] != StrategyPreferIPv4 {
			t.Fatalf("strategy = %v, want %q", out["strategy"], StrategyPreferIPv4)
		}
		if out["cache_capacity"] != cacheCapacity {
			t.Fatalf("cache_capacity = %v, want %d", out["cache_capacity"], cacheCapacity)
		}

		servers := out["servers"].([]map[string]any)
		if len(servers) != 5 {
			t.Fatalf("expected 5 servers including hosts-dns, got %d", len(servers))
		}

		dial := findServer(servers, ServerTagDial)
		if _, hasDetour := dial["detour"]; dial["type"] != "https" || dial["server"] != "1.12.12.12" || hasDetour {
			t.Fatalf("unexpected dial-dns server (must omit detour): %#v", dial)
		}
		direct := findServer(servers, ServerTagDirect)
		if _, hasDetour := direct["detour"]; direct["type"] != "https" || direct["server"] != "1.12.12.12" || hasDetour {
			t.Fatalf("unexpected direct-dns server (must omit detour): %#v", direct)
		}
		remote := findServer(servers, ServerTagRemote)
		if remote["type"] != "https" || remote["server"] != "8.8.8.8" || remote["detour"] != detourURLTest {
			t.Fatalf("unexpected remote-dns server: %#v", remote)
		}
		hosts := findServer(servers, ServerTagHosts)
		predefined := hosts["predefined"].(map[string][]string)
		if !slices.Equal(predefined["app.internal"], []string{"10.0.0.10", "10.0.0.11"}) {
			t.Fatalf("unexpected hosts predefined map: %#v", predefined)
		}

		rules := out["rules"].([]map[string]any)
		for _, r := range rules {
			if rs, ok := r["rule_set"].([]string); ok && slices.Contains(rs, "geoip-cn") {
				t.Fatalf("DNS rules must never reference geoip-cn")
			}
		}

		idxHosts := findDNSRuleIndex(rules, func(r map[string]any) bool { return r["server"] == ServerTagHosts })
		idxDNSSD := findDNSRuleIndex(rules, func(r map[string]any) bool { return r["rcode"] == "NXDOMAIN" })
		idxSystem := findDNSRuleIndex(rules, func(r map[string]any) bool {
			ds, _ := r["domain_suffix"].([]string)
			return slices.Contains(ds, "ts.net") && r["server"] == ServerTagSystem
		})
		idxClashDirect := findDNSRuleIndex(rules, func(r map[string]any) bool { return r["clash_mode"] == "direct" })
		idxClashGlobal := findDNSRuleIndex(rules, func(r map[string]any) bool { return r["clash_mode"] == "global" })
		idxCNSuffix := findDNSRuleIndex(rules, func(r map[string]any) bool {
			ds, _ := r["domain_suffix"].([]string)
			return slices.Contains(ds, "aliyun.com") && r["server"] == ServerTagDirect
		})
		idxAI := findDNSRuleIndex(rules, func(r map[string]any) bool {
			ds, _ := r["domain_suffix"].([]string)
			return slices.Contains(ds, "openai.com") && r["server"] == ServerTagRemote
		})
		idxGeoSite := findDNSRuleIndex(rules, func(r map[string]any) bool {
			rs, _ := r["rule_set"].([]string)
			return slices.Equal(rs, []string{"geosite-cn"}) && r["server"] == ServerTagDirect
		})

		ordered := []struct {
			name string
			idx  int
		}{
			{"hosts", idxHosts},
			{"dns-sd", idxDNSSD},
			{"private system-dns", idxSystem},
			{"clash_mode direct", idxClashDirect},
			{"clash_mode global", idxClashGlobal},
			{"cn suffixes", idxCNSuffix},
			{"ai suffixes", idxAI},
			{"geosite-cn", idxGeoSite},
		}
		for i, item := range ordered {
			if item.idx == -1 {
				t.Fatalf("missing expected DNS rule: %s", item.name)
			}
			if i > 0 && item.idx <= ordered[i-1].idx {
				t.Fatalf("DNS rule ordering broken: %s (%d) must come after %s (%d)", item.name, item.idx, ordered[i-1].name, ordered[i-1].idx)
			}
		}
	})

	t.Run("plain UDP direct and custom domain DoH remote", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			DirectServer: "223.5.5.5",
			RemoteServer: "https://custom-doh.example.com:8443/query",
			Strategy:     StrategyIPv4Only,
		}
		out := BuildDNS(BuildOptions{
			Config: cfg,
		})
		servers := out["servers"].([]map[string]any)
		if findServer(servers, ServerTagHosts) != nil {
			t.Fatalf("hosts-dns must be omitted when Hosts is empty")
		}

		direct := findServer(servers, ServerTagDirect)
		if _, hasDetour := direct["detour"]; direct["type"] != "udp" || direct["server"] != "223.5.5.5" || direct["server_port"] != 53 || hasDetour {
			t.Fatalf("unexpected udp direct-dns (must omit detour): %#v", direct)
		}

		remote := findServer(servers, ServerTagRemote)
		if remote["type"] != "https" || remote["server"] != "custom-doh.example.com" || remote["server_port"] != 8443 || remote["path"] != "/query" || remote["domain_resolver"] != ServerTagDial {
			t.Fatalf("unexpected custom DoH remote-dns: %#v", remote)
		}
	})

	t.Run("internal domain suffixes resolve via system-dns before clash_mode rules", func(t *testing.T) {
		t.Parallel()

		out := BuildDNS(BuildOptions{
			InternalDomainSuffixes: []string{"corp.internal", "oa.company"},
			Config:                 DefaultConfig(),
		})
		rules := out["rules"].([]map[string]any)

		idxInternal := findDNSRuleIndex(rules, func(r map[string]any) bool {
			suffixes, _ := r["domain_suffix"].([]string)
			return r["server"] == ServerTagSystem && slices.Equal(suffixes, []string{"corp.internal", "oa.company"})
		})
		idxClashDirect := findDNSRuleIndex(rules, func(r map[string]any) bool {
			return r["clash_mode"] == "Direct"
		})
		if idxInternal == -1 {
			t.Fatalf("expected internal domain suffix system-dns rule")
		}
		if idxClashDirect != -1 && idxInternal > idxClashDirect {
			t.Fatalf("internal domain suffix rule (%d) must precede clash_mode Direct (%d)", idxInternal, idxClashDirect)
		}
	})

	t.Run("custom domain rules emit after clash_mode and before CN/AI/geosite rules", func(t *testing.T) {
		t.Parallel()

		out := BuildDNS(BuildOptions{
			CNDirect:        true,
			AIProxy:         true,
			AIProxySuffixes: []string{"openai.com"},
			Config:          DefaultConfig(),
			CustomDomainRules: []CustomDomainRule{
				{MatchType: "domain", Value: "sssss2a.jouriva.com", Server: ServerTagDirect},
				{MatchType: "domain_suffix", Value: "openai.com", Server: ServerTagDirect},
				{MatchType: "domain_keyword", Value: "internal-api", Server: ServerTagRemote},
				{MatchType: "ip_cidr", Value: "10.0.0.0/8", Server: ServerTagDirect}, // 非域名匹配应忽略
			},
		})
		rules := out["rules"].([]map[string]any)

		idxClashGlobal := findDNSRuleIndex(rules, func(r map[string]any) bool {
			return r["clash_mode"] == "global"
		})
		idxCustomDomain := findDNSRuleIndex(rules, func(r map[string]any) bool {
			domains, _ := r["domain"].([]string)
			return r["server"] == ServerTagDirect && slices.Equal(domains, []string{"sssss2a.jouriva.com"})
		})
		idxCustomSuffix := findDNSRuleIndex(rules, func(r map[string]any) bool {
			suffixes, _ := r["domain_suffix"].([]string)
			return r["server"] == ServerTagDirect && slices.Equal(suffixes, []string{"openai.com"})
		})
		idxCustomKeyword := findDNSRuleIndex(rules, func(r map[string]any) bool {
			kws, _ := r["domain_keyword"].([]string)
			return r["server"] == ServerTagRemote && slices.Equal(kws, []string{"internal-api"})
		})
		idxCN := findDNSRuleIndex(rules, func(r map[string]any) bool {
			suffixes, _ := r["domain_suffix"].([]string)
			return r["server"] == ServerTagDirect && slices.Contains(suffixes, "cn")
		})
		idxAI := findDNSRuleIndex(rules, func(r map[string]any) bool {
			suffixes, _ := r["domain_suffix"].([]string)
			return r["server"] == ServerTagRemote && slices.Equal(suffixes, []string{"openai.com"})
		})
		idxGeoSite := findDNSRuleIndex(rules, func(r map[string]any) bool {
			rs, _ := r["rule_set"].([]string)
			return slices.Contains(rs, "geosite-cn")
		})
		if idxIgnored := findDNSRuleIndex(rules, func(r map[string]any) bool {
			_, ok := r["ip_cidr"]
			return ok
		}); idxIgnored != -1 {
			t.Fatalf("non-domain custom rule must not be emitted into DNS rules")
		}

		for _, pair := range []struct {
			name string
			idx  int
		}{
			{"clash_mode global", idxClashGlobal},
			{"custom domain", idxCustomDomain},
			{"custom suffix", idxCustomSuffix},
			{"custom keyword", idxCustomKeyword},
			{"CN direct", idxCN},
			{"AI proxy", idxAI},
			{"geosite-cn", idxGeoSite},
		} {
			if pair.idx == -1 {
				t.Fatalf("missing expected DNS rule: %s", pair.name)
			}
		}
		if !(idxClashGlobal < idxCustomDomain && idxCustomDomain < idxCustomSuffix && idxCustomSuffix < idxCustomKeyword) {
			t.Fatalf("custom DNS rules out of order: clashGlobal=%d domain=%d suffix=%d kw=%d", idxClashGlobal, idxCustomDomain, idxCustomSuffix, idxCustomKeyword)
		}
		if !(idxCustomKeyword < idxCN && idxCustomKeyword < idxAI && idxCustomKeyword < idxGeoSite) {
			t.Fatalf("custom DNS rules must precede CN/AI/geosite: kw=%d cn=%d ai=%d geosite=%d", idxCustomKeyword, idxCN, idxAI, idxGeoSite)
		}
	})
}

func findServer(servers []map[string]any, tag string) map[string]any {
	for _, s := range servers {
		if s["tag"] == tag {
			return s
		}
	}
	return nil
}

func findDNSRuleIndex(rules []map[string]any, match func(map[string]any) bool) int {
	for i, r := range rules {
		if match(r) {
			return i
		}
	}
	return -1
}
