package rule

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func TestDefaultConfigAndSuffixLists(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	if !cfg.Presets.CNDirect || !cfg.Presets.PrivateDirect || !cfg.Presets.BlockQUIC || !cfg.Presets.AIProxy {
		t.Fatalf("unexpected default presets: %+v", cfg.Presets)
	}
	if cfg.Presets.AdBlock {
		t.Fatalf("expected AdBlock default false")
	}
	if cfg.CustomRules == nil || len(cfg.CustomRules) != 0 {
		t.Fatalf("expected non-nil empty CustomRules, got %#v", cfg.CustomRules)
	}

	ai := AIProxySuffixes()
	for _, want := range []string{"openai.com", "anthropic.com", "claude.ai", "gemini.google", "github.com", "cursor.com", "huggingface.co", "perplexity.ai", "grok.com", "discord.com", "x.com"} {
		if !slices.Contains(ai, want) {
			t.Errorf("AIProxySuffixes missing %q", want)
		}
	}
	if slices.Contains(ai, "linran.top") {
		t.Fatalf("AIProxySuffixes must not contain personal domain linran.top")
	}

	// 验证返回副本，防止调用方修改污染内部切片。
	ai[0] = "mutated.example"
	if AIProxySuffixes()[0] == "mutated.example" {
		t.Fatalf("AIProxySuffixes did not return defensive copy")
	}
}

func TestConfigNormalizeAndValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     Config
		wantErr error
		check   func(t *testing.T, norm Config)
	}{
		{
			name: "valid normalized custom rules",
			cfg: Config{
				Presets: DefaultConfig().Presets,
				CustomRules: []CustomRule{
					{ID: " r1 ", Enabled: true, MatchType: " DOMAIN_SUFFIX ", Value: " .Example.COM ", Action: " PROXY "},
					{ID: "r2", Enabled: true, MatchType: "ip_cidr", Value: "10.20.0.0/16", Action: "direct"},
					{ID: "r3", Enabled: false, MatchType: "process_name", Value: "MyApp.exe", Action: "reject"},
				},
			},
			check: func(t *testing.T, norm Config) {
				t.Helper()
				if norm.CustomRules[0].ID != "r1" || norm.CustomRules[0].MatchType != MatchDomainSuffix || norm.CustomRules[0].Value != "example.com" || norm.CustomRules[0].Action != ActionProxy {
					t.Fatalf("unexpected normalized rule[0]: %+v", norm.CustomRules[0])
				}
				if norm.CustomRules[2].Value != "MyApp.exe" {
					t.Fatalf("process_name case should be preserved, got %q", norm.CustomRules[2].Value)
				}
			},
		},
		{
			name: "invalid match type",
			cfg: Config{
				CustomRules: []CustomRule{
					{ID: "r1", Enabled: true, MatchType: "regex", Value: "foo", Action: "proxy"},
				},
			},
			wantErr: ErrInvalidMatchType,
		},
		{
			name: "invalid action",
			cfg: Config{
				CustomRules: []CustomRule{
					{ID: "r1", Enabled: true, MatchType: "domain", Value: "foo.com", Action: "drop"},
				},
			},
			wantErr: ErrInvalidAction,
		},
		{
			name: "empty value",
			cfg: Config{
				CustomRules: []CustomRule{
					{ID: "r1", Enabled: true, MatchType: "domain", Value: "   ", Action: "proxy"},
				},
			},
			wantErr: ErrEmptyRuleValue,
		},
		{
			name: "invalid ip cidr",
			cfg: Config{
				CustomRules: []CustomRule{
					{ID: "r1", Enabled: true, MatchType: "ip_cidr", Value: "192.168.1.1", Action: "direct"},
				},
			},
			wantErr: ErrInvalidIPCIDR,
		},
		{
			name: "duplicate rule id",
			cfg: Config{
				CustomRules: []CustomRule{
					{ID: "dup", Enabled: true, MatchType: "domain", Value: "a.com", Action: "proxy"},
					{ID: "dup", Enabled: true, MatchType: "domain", Value: "b.com", Action: "direct"},
				},
			},
			wantErr: ErrDuplicateRuleID,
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
			if tc.check != nil {
				tc.check(t, norm)
			}
		})
	}
}

func TestStorePersistence(t *testing.T) {
	t.Parallel()

	t.Run("empty dir rejected", func(t *testing.T) {
		t.Parallel()
		_, err := NewStore("  ")
		if !errors.Is(err, ErrInvalidStoreDir) {
			t.Fatalf("NewStore error = %v, want %v", err, ErrInvalidStoreDir)
		}
	})

	t.Run("load default save and reload", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		initial, err := store.Load()
		if err != nil {
			t.Fatalf("Load initial: %v", err)
		}
		if initial.Presets != DefaultConfig().Presets {
			t.Fatalf("initial presets mismatch: %+v", initial.Presets)
		}

		input := Config{
			Presets: Presets{
				CNDirect:      true,
				PrivateDirect: true,
				BlockQUIC:     false,
				AIProxy:       true,
				AdBlock:       true,
			},
			CustomRules: []CustomRule{
				{Enabled: true, MatchType: MatchDomainSuffix, Value: ".example.org", Action: ActionDirect},
			},
		}

		saved, err := store.Save(input)
		if err != nil {
			t.Fatalf("Save: %v", err)
		}
		if saved.CustomRules[0].ID == "" {
			t.Fatalf("expected generated ID for custom rule")
		}
		if saved.CustomRules[0].Value != "example.org" {
			t.Fatalf("expected normalized domain suffix, got %q", saved.CustomRules[0].Value)
		}

		loaded, err := store.Load()
		if err != nil {
			t.Fatalf("Load saved: %v", err)
		}
		if loaded.Presets != saved.Presets || len(loaded.CustomRules) != 1 || loaded.CustomRules[0] != saved.CustomRules[0] {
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
		if err := os.WriteFile(filepath.Join(dir, rulesFileName), []byte("{invalid"), 0o600); err != nil {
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
				cfg := DefaultConfig()
				cfg.CustomRules = []CustomRule{
					{Enabled: true, MatchType: MatchDomain, Value: "example.com", Action: ActionProxy},
				}
				if _, err := store.Save(cfg); err != nil {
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

func TestRequiredBuiltinRuleSets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		presets Presets
		want    []string
	}{
		{
			name:    "default cn direct only",
			presets: Presets{CNDirect: true, AdBlock: false},
			want:    []string{RuleSetGeoIPCN, RuleSetGeoSiteCN},
		},
		{
			name:    "cn direct and adblock",
			presets: Presets{CNDirect: true, AdBlock: true},
			want:    []string{RuleSetGeoIPCN, RuleSetGeoSiteCN, RuleSetAdBlock},
		},
		{
			name:    "adblock only",
			presets: Presets{CNDirect: false, AdBlock: true},
			want:    []string{RuleSetAdBlock},
		},
		{
			name:    "none enabled",
			presets: Presets{CNDirect: false, AdBlock: false},
			want:    []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := RequiredBuiltinRuleSets(Config{Presets: tc.presets})
			if !slices.Equal(got, tc.want) {
				t.Fatalf("RequiredBuiltinRuleSets() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuildRoutePriorityAndPlatforms(t *testing.T) {
	t.Parallel()

	t.Run("full priority order on windows with TUN", func(t *testing.T) {
		t.Parallel()

		cfg := DefaultConfig()
		cfg.Presets.AdBlock = true
		cfg.CustomRules = []CustomRule{
			{ID: "c1", Enabled: true, MatchType: MatchDomain, Value: "custom.example.com", Action: ActionReject},
			{ID: "c2", Enabled: false, MatchType: MatchDomain, Value: "disabled.example.com", Action: ActionDirect},
		}

		ruleSets := []map[string]any{
			{"tag": RuleSetGeoIPCN, "type": "local", "format": "binary", "path": "/tmp/geoip-cn.srs"},
		}
		route := BuildRoute(BuildOptions{
			Platform:   "windows",
			TUNEnabled: true,
			Config:     cfg,
			RuleSets:   ruleSets,
			CustomRuleSetRefs: []CustomRuleSetRef{
				{Tag: "my-work", Action: ActionDirect},
				{Tag: "my-proxy", Action: ActionProxy},
			},
		})

		if route["auto_detect_interface"] != true {
			t.Fatalf("expected auto_detect_interface true")
		}
		if route["default_domain_resolver"] != "dial-dns" {
			t.Fatalf("expected default_domain_resolver dial-dns")
		}
		if route["final"] != OutboundProxy {
			t.Fatalf("expected final %q", OutboundProxy)
		}
		if gotRS, ok := route["rule_set"].([]map[string]any); !ok || len(gotRS) != 1 {
			t.Fatalf("expected rule_set preserved, got %#v", route["rule_set"])
		}

		rules, ok := route["rules"].([]map[string]any)
		if !ok {
			t.Fatalf("rules has unexpected type %T", route["rules"])
		}

		idxSniff := findRuleIndex(rules, func(r map[string]any) bool { return r["action"] == "sniff" })
		idxHijack := findRuleIndex(rules, func(r map[string]any) bool { return r["action"] == "hijack-dns" })
		idxClashDirect := findRuleIndex(rules, func(r map[string]any) bool { return r["clash_mode"] == "direct" })
		idxClashGlobal := findRuleIndex(rules, func(r map[string]any) bool { return r["clash_mode"] == "global" })
		idxCustom := findRuleIndex(rules, func(r map[string]any) bool {
			vals, _ := r["domain"].([]string)
			return slices.Contains(vals, "custom.example.com") && r["action"] == "reject"
		})
		idxDisabled := findRuleIndex(rules, func(r map[string]any) bool {
			vals, _ := r["domain"].([]string)
			return slices.Contains(vals, "disabled.example.com")
		})
		idxICMP := findRuleIndex(rules, func(r map[string]any) bool { return r["network"] == "icmp" })
		idxWin7680 := findRuleIndex(rules, func(r map[string]any) bool { return r["network"] == "tcp" && r["port"] == 7680 && r["action"] == "reject" })
		idxQUIC := findRuleIndex(rules, func(r map[string]any) bool { return r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject" })
		idxBlanketUDP := findRuleIndex(rules, func(r map[string]any) bool {
			_, hasPort := r["port"]
			return r["network"] == "udp" && !hasPort
		})
		idxAdBlock := findRuleIndex(rules, func(r map[string]any) bool {
			rs, _ := r["rule_set"].([]string)
			return slices.Contains(rs, RuleSetAdBlock) && r["action"] == "reject"
		})
		idxCustomRS := findRuleIndex(rules, func(r map[string]any) bool {
			rs, _ := r["rule_set"].([]string)
			return slices.Contains(rs, "my-work") && r["outbound"] == OutboundDirect
		})
		idxCNRuleSet := findRuleIndex(rules, func(r map[string]any) bool {
			rs, _ := r["rule_set"].([]string)
			return slices.Equal(rs, []string{RuleSetGeoSiteCN, RuleSetGeoIPCN}) && r["outbound"] == OutboundDirect
		})
		idxAI := findRuleIndex(rules, func(r map[string]any) bool {
			ds, _ := r["domain_suffix"].([]string)
			return slices.Contains(ds, "openai.com") && r["outbound"] == OutboundProxy
		})
		idxResolve := findRuleIndex(rules, func(r map[string]any) bool {
			return r["inbound"] == "tun-in" && r["action"] == "resolve" && r["strategy"] == "ipv4_only"
		})

		if idxDisabled != -1 {
			t.Fatalf("disabled custom rule must not be emitted")
		}
		if idxBlanketUDP != -1 {
			t.Fatalf("must not force all remaining UDP direct")
		}

		ordered := []struct {
			name string
			idx  int
		}{
			{"sniff", idxSniff},
			{"hijack-dns", idxHijack},
			{"clash_mode direct", idxClashDirect},
			{"clash_mode global", idxClashGlobal},
			{"custom rule", idxCustom},
			{"private icmp", idxICMP},
			{"windows tcp/7680", idxWin7680},
			{"block quic", idxQUIC},
			{"ad-block", idxAdBlock},
			{"custom ruleset", idxCustomRS},
			{"ai proxy", idxAI},
			{"cn ruleset", idxCNRuleSet},
			{"tun resolve", idxResolve},
		}
		for i, item := range ordered {
			if item.idx == -1 {
				t.Fatalf("missing expected rule: %s", item.name)
			}
			if i > 0 && item.idx <= ordered[i-1].idx {
				t.Fatalf("rule ordering broken: %s (%d) must come after %s (%d)", item.name, item.idx, ordered[i-1].name, ordered[i-1].idx)
			}
		}
	})

	t.Run("darwin without TUN omits sniff resolve and windows 7680", func(t *testing.T) {
		t.Parallel()

		route := BuildRoute(BuildOptions{
			Platform:   "darwin",
			TUNEnabled: false,
			Config:     DefaultConfig(),
		})
		rules := route["rules"].([]map[string]any)

		if idx := findRuleIndex(rules, func(r map[string]any) bool { return r["action"] == "sniff" }); idx != -1 {
			t.Fatalf("sniff must be omitted when TUNEnabled is false")
		}
		if idx := findRuleIndex(rules, func(r map[string]any) bool { return r["action"] == "resolve" }); idx != -1 {
			t.Fatalf("resolve must be omitted when TUNEnabled is false")
		}
		if idx := findRuleIndex(rules, func(r map[string]any) bool { return r["port"] == 7680 }); idx != -1 {
			t.Fatalf("tcp/7680 reject must only be emitted on windows")
		}
		if idx := findRuleIndex(rules, func(r map[string]any) bool {
			procs, _ := r["process_name"].([]string)
			return slices.Contains(procs, "IPNExtension")
		}); idx == -1 {
			t.Fatalf("expected macOS Tailscale process names")
		}
	})

	t.Run("vpn compat adds enterprise VPN processes and internal domain direct rules", func(t *testing.T) {
		t.Parallel()

		route := BuildRoute(BuildOptions{
			Platform:           "windows",
			VPNCompat:          true,
			VPNInternalDomains: []string{"oa.corp", "git.internal"},
			VPNBypassProcesses: []string{"CustomVPN.exe"},
			Config:             DefaultConfig(),
		})
		rules := route["rules"].([]map[string]any)

		if idx := findRuleIndex(rules, func(r map[string]any) bool {
			procs, _ := r["process_name"].([]string)
			return r["outbound"] == "direct-out" && slices.Contains(procs, "SdpServ.exe") && slices.Contains(procs, "CustomVPN.exe")
		}); idx == -1 {
			t.Fatalf("expected windows enterprise VPN process direct rule including SdpServ.exe and CustomVPN.exe")
		}

		if idx := findRuleIndex(rules, func(r map[string]any) bool {
			suffixes, _ := r["domain_suffix"].([]string)
			return r["outbound"] == "direct-out" && slices.Equal(suffixes, []string{"oa.corp", "git.internal"})
		}); idx == -1 {
			t.Fatalf("expected internal domain suffix direct rule")
		}
	})

	t.Run("resolve strategy follows BuildOptions.ResolveStrategy", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name string
			in   string
			want string
		}{
			{name: "empty defaults to ipv4_only", in: "", want: "ipv4_only"},
			{name: "prefer_ipv4 propagated", in: "prefer_ipv4", want: "prefer_ipv4"},
			{name: "prefer_ipv6 propagated", in: " PREFER_IPV6 ", want: "prefer_ipv6"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				route := BuildRoute(BuildOptions{
					Platform:        "linux",
					TUNEnabled:      true,
					ResolveStrategy: tc.in,
					Config:          DefaultConfig(),
				})
				rules := route["rules"].([]map[string]any)
				if idx := findRuleIndex(rules, func(r map[string]any) bool {
					return r["inbound"] == "tun-in" && r["action"] == "resolve" && r["strategy"] == tc.want
				}); idx == -1 {
					t.Fatalf("expected tun-in resolve rule with strategy %q, got %#v", tc.want, rules)
				}
			})
		}
	})
}

func findRuleIndex(rules []map[string]any, match func(map[string]any) bool) int {
	for i, r := range rules {
		if match(r) {
			return i
		}
	}
	return -1
}
