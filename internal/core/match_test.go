package core

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

const matchTestConfigJSON = `{
  "log": {
    "disabled": true
  },
  "dns": {
    "servers": [
      {
        "type": "hosts",
        "tag": "static-hosts",
        "predefined": {
          "geoip.example": ["10.10.1.2"],
          "proxy.example": ["198.51.100.20"]
        }
      }
    ],
    "final": "static-hosts"
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    },
    {
      "type": "direct",
      "tag": "hk-01"
    },
    {
      "type": "direct",
      "tag": "jp-01"
    },
    {
      "type": "selector",
      "tag": "region",
      "outbounds": ["hk-01", "jp-01"],
      "default": "hk-01"
    },
    {
      "type": "selector",
      "tag": "proxy",
      "outbounds": ["region", "direct"],
      "default": "region"
    }
  ],
  "route": {
    "rules": [
      {
        "action": "sniff"
      },
      {
        "clash_mode": "global",
        "outbound": "proxy"
      },
      {
        "clash_mode": "direct",
        "outbound": "direct"
      },
      {
        "domain_suffix": ["blocked.example"],
        "action": "reject"
      },
      {
        "domain_suffix": ["china.example"],
        "outbound": "direct"
      },
      {
        "ip_cidr": ["10.10.0.0/16"],
        "outbound": "direct"
      },
      {
        "port": [8443],
        "network": "udp",
        "outbound": "proxy"
      }
    ],
    "final": "proxy"
  },
  "experimental": {
    "clash_api": {
      "default_mode": "rule"
    }
  }
}`

func TestParseMatchTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		rawTarget    string
		fallbackPort uint16
		wantHost     string
		wantPort     uint16
		wantErr      bool
	}{
		{
			name:      "plain domain defaults to 443",
			rawTarget: "Example.COM",
			wantHost:  "example.com",
			wantPort:  443,
		},
		{
			name:         "plain domain uses fallback port",
			rawTarget:    "api.github.com.",
			fallbackPort: 8443,
			wantHost:     "api.github.com",
			wantPort:     8443,
		},
		{
			name:      "domain with explicit port",
			rawTarget: "api.github.com:8080",
			wantHost:  "api.github.com",
			wantPort:  8080,
		},
		{
			name:      "https url with path and query",
			rawTarget: "https://sub.example.com/v1/test?a=1#frag",
			wantHost:  "sub.example.com",
			wantPort:  443,
		},
		{
			name:      "http url with explicit port",
			rawTarget: "http://1.1.1.1:80/path",
			wantHost:  "1.1.1.1",
			wantPort:  80,
		},
		{
			name:      "bare ipv4",
			rawTarget: "8.8.8.8",
			wantHost:  "8.8.8.8",
			wantPort:  443,
		},
		{
			name:      "bare ipv6",
			rawTarget: "2606:4700:4700::1111",
			wantHost:  "2606:4700:4700::1111",
			wantPort:  443,
		},
		{
			name:      "bracketed ipv6 with port",
			rawTarget: "[::1]:8443",
			wantHost:  "::1",
			wantPort:  8443,
		},
		{
			name:      "bracketed ipv6 without port",
			rawTarget: "[::1]",
			wantHost:  "::1",
			wantPort:  443,
		},
		{
			name:      "empty target",
			rawTarget: "   ",
			wantErr:   true,
		},
		{
			name:      "unsupported scheme",
			rawTarget: "ftp://example.com",
			wantErr:   true,
		},
		{
			name:      "invalid port zero",
			rawTarget: "example.com:0",
			wantErr:   true,
		},
		{
			name:      "invalid port overflow",
			rawTarget: "example.com:70000",
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			host, port, err := parseMatchTarget(tc.rawTarget, tc.fallbackPort)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidTarget) {
					t.Fatalf("parseMatchTarget(%q) err = %v, want ErrInvalidTarget", tc.rawTarget, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMatchTarget(%q) unexpected err = %v", tc.rawTarget, err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("parseMatchTarget(%q) = (%q, %d), want (%q, %d)", tc.rawTarget, host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestNormalizeMatchNetwork(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "empty defaults to tcp", in: "", want: "tcp"},
		{name: "tcp lowercase", in: "tcp", want: "tcp"},
		{name: "udp uppercase", in: "UDP", want: "udp"},
		{name: "invalid icmp", in: "icmp", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeMatchNetwork(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidTarget) {
					t.Fatalf("normalizeMatchNetwork(%q) err = %v, want ErrInvalidTarget", tc.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeMatchNetwork(%q) unexpected err = %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeMatchNetwork(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestManagerMatchRouteStopped(t *testing.T) {
	t.Parallel()

	mgr := New(nil)
	_, err := mgr.MatchRoute(context.Background(), "example.com", 443, "tcp")
	if !errors.Is(err, ErrNotRunning) {
		t.Fatalf("MatchRoute(stopped) err = %v, want ErrNotRunning", err)
	}
}

func TestManagerMatchRouteLive(t *testing.T) {
	t.Parallel()

	mgr := New(nil)
	ctx := context.Background()
	if err := mgr.Start(ctx, "match-test", []byte(matchTestConfigJSON)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Stop(context.Background())
	})

	tests := []struct {
		name           string
		mode           string
		target         string
		port           uint16
		network        string
		wantAction     string
		wantOutbound   string
		wantChain      []string
		wantResolvedIP string
		wantRuleSubstr string
	}{
		{
			name:           "domain suffix direct rule",
			mode:           "rule",
			target:         "https://www.china.example/path",
			wantAction:     "route",
			wantOutbound:   "direct",
			wantChain:      []string{"direct"},
			wantRuleSubstr: "china.example",
		},
		{
			name:           "reject rule",
			mode:           "rule",
			target:         "ads.blocked.example:443",
			wantAction:     "reject",
			wantOutbound:   "",
			wantChain:      []string{},
			wantRuleSubstr: "blocked.example",
		},
		{
			name:           "dns lookup feeds ip_cidr rule",
			mode:           "rule",
			target:         "geoip.example",
			wantAction:     "route",
			wantOutbound:   "direct",
			wantChain:      []string{"direct"},
			wantResolvedIP: "10.10.1.2",
			wantRuleSubstr: "10.10.0.0/16",
		},
		{
			name:           "nested selector chain expansion on final",
			mode:           "rule",
			target:         "proxy.example",
			wantAction:     "route",
			wantOutbound:   "hk-01",
			wantChain:      []string{"proxy", "region", "hk-01"},
			wantResolvedIP: "198.51.100.20",
			wantRuleSubstr: "final",
		},
		{
			name:           "direct ip match without dns lookup",
			mode:           "rule",
			target:         "10.10.5.6:80",
			wantAction:     "route",
			wantOutbound:   "direct",
			wantChain:      []string{"direct"},
			wantRuleSubstr: "10.10.0.0/16",
		},
		{
			name:           "udp port rule",
			mode:           "rule",
			target:         "198.51.100.5",
			port:           8443,
			network:        "udp",
			wantAction:     "route",
			wantOutbound:   "hk-01",
			wantChain:      []string{"proxy", "region", "hk-01"},
			wantRuleSubstr: "8443",
		},
		{
			name:           "clash mode direct overrides domain rules",
			mode:           "direct",
			target:         "proxy.example",
			wantAction:     "route",
			wantOutbound:   "direct",
			wantChain:      []string{"direct"},
			wantResolvedIP: "198.51.100.20",
			wantRuleSubstr: "clash_mode=direct",
		},
		{
			name:           "clash mode global routes all through proxy chain",
			mode:           "global",
			target:         "www.china.example",
			wantAction:     "route",
			wantOutbound:   "hk-01",
			wantChain:      []string{"proxy", "region", "hk-01"},
			wantRuleSubstr: "clash_mode=global",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := mgr.SetMode(tc.mode); err != nil {
				t.Fatalf("SetMode(%q): %v", tc.mode, err)
			}

			got, err := mgr.MatchRoute(ctx, tc.target, tc.port, tc.network)
			if err != nil {
				t.Fatalf("MatchRoute(%q) error = %v", tc.target, err)
			}
			if got.Action != tc.wantAction {
				t.Fatalf("Action = %q, want %q (rule=%q)", got.Action, tc.wantAction, got.MatchedRule)
			}
			if got.Outbound != tc.wantOutbound {
				t.Fatalf("Outbound = %q, want %q", got.Outbound, tc.wantOutbound)
			}
			if !slices.Equal(got.Chain, tc.wantChain) {
				t.Fatalf("Chain = %#v, want %#v", got.Chain, tc.wantChain)
			}
			if !strings.EqualFold(got.Mode, tc.mode) {
				t.Fatalf("Mode = %q, want %q", got.Mode, tc.mode)
			}
			if tc.wantRuleSubstr != "" && !strings.Contains(got.MatchedRule, tc.wantRuleSubstr) {
				t.Fatalf("MatchedRule = %q, want substring %q", got.MatchedRule, tc.wantRuleSubstr)
			}
			if tc.wantResolvedIP != "" && !slices.Contains(got.ResolvedIPs, tc.wantResolvedIP) {
				t.Fatalf("ResolvedIPs = %#v, want %q", got.ResolvedIPs, tc.wantResolvedIP)
			}
		})
	}
}
