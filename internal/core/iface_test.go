package core

import (
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// stubInterfaceProbe 为动态网卡解析与后台监听提供线程安全的可控测试桩。
type stubInterfaceProbe struct {
	mu      sync.RWMutex
	sockets []string
	ifaces  []NetInterface
	sockErr error
	ifErr   error
}

func (s *stubInterfaceProbe) WireGuardSockets() ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sockErr != nil {
		return nil, s.sockErr
	}
	out := make([]string, len(s.sockets))
	copy(out, s.sockets)
	return out, nil
}

func (s *stubInterfaceProbe) NetInterfaces() ([]NetInterface, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ifErr != nil {
		return nil, s.ifErr
	}
	out := make([]NetInterface, len(s.ifaces))
	copy(out, s.ifaces)
	return out, nil
}

func (s *stubInterfaceProbe) setState(sockets []string, ifaces []NetInterface) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sockets = sockets
	s.ifaces = ifaces
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("ParsePrefix(%q) error = %v", raw, err)
	}
	return p
}

func TestResolveConfigInterfaces(t *testing.T) {
	t.Parallel()

	activeFlags := net.FlagUp | net.FlagRunning
	downFlags := net.FlagUp

	tests := []struct {
		name           string
		configJSON     string
		sockets        []string
		ifaces         []NetInterface
		wantHasDynamic bool
		wantBindings   map[string]string
		wantOutBind    map[string]*string
		wantErr        bool
	}{
		{
			name: "auto:wireguard resolves live wireguard socket and ignores tailscale and kite tun",
			configJSON: `{
				"log": {"level": "info"},
				"outbounds": [
					{"type": "direct", "tag": "wg-direct", "bind_interface": "auto:wireguard"},
					{"type": "direct", "tag": "plain-direct"}
				],
				"route": {"final": "wg-direct"}
			}`,
			sockets: []string{
				"/var/run/wireguard/utun4.sock",
				"/var/run/wireguard/utun5.sock",
				"/var/run/wireguard/utun6.sock",
				"/var/run/wireguard/utun8.sock",
			},
			ifaces: []NetInterface{
				{Name: "utun4", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "100.64.10.2/32")}},
				{Name: "utun5", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "198.18.0.1/30")}},
				{Name: "utun6", Flags: downFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.200.0.2/24")}},
				{Name: "utun8", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.200.0.8/24")}},
			},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"wg-direct": "utun8"},
			wantOutBind:    map[string]*string{"wg-direct": ptrString("utun8"), "plain-direct": nil},
		},
		{
			name: "auto:tailscale resolves 100.64.x.x utun4 and ignores kite tun",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "ts-direct", "bind_interface": "auto:tailscale"}
				]
			}`,
			ifaces: []NetInterface{
				{Name: "utun2", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "198.18.0.1/30")}},
				{Name: "utun3", Flags: downFlags, Addrs: []netip.Prefix{mustPrefix(t, "100.64.1.1/32")}},
				{Name: "utun4", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "100.64.20.5/32")}},
			},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"ts-direct": "utun4"},
			wantOutBind:    map[string]*string{"ts-direct": ptrString("utun4")},
		},
		{
			name: "auto:tailscale matches ipv6 tailscale prefix",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "ts-v6", "bind_interface": "auto:tailscale"}
				]
			}`,
			ifaces: []NetInterface{
				{Name: "utun7", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "fd7a:115c:a1e0::1234/128")}},
			},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"ts-v6": "utun7"},
			wantOutBind:    map[string]*string{"ts-v6": ptrString("utun7")},
		},
		{
			name: "auto:cidr matches custom subnet",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "corp-direct", "bind_interface": "auto:cidr:172.24.0.0/16"}
				]
			}`,
			ifaces: []NetInterface{
				{Name: "en0", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "192.168.1.10/24")}},
				{Name: "utun9", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "172.24.8.42/24")}},
			},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"corp-direct": "utun9"},
			wantOutBind:    map[string]*string{"corp-direct": ptrString("utun9")},
		},
		{
			name: "legacy utun8 remaps to utun12 after wireguard-go restart",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "legacy-wg", "bind_interface": "utun8"}
				]
			}`,
			sockets: []string{"/var/run/wireguard/utun12.sock"},
			ifaces: []NetInterface{
				{Name: "utun12", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "10.66.0.2/24")}},
			},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"legacy-wg": "utun12"},
			wantOutBind:    map[string]*string{"legacy-wg": ptrString("utun12")},
		},
		{
			name: "missing vpn strips bind_interface and records empty binding",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "wg-offline", "bind_interface": "auto:wireguard"}
				]
			}`,
			sockets:        nil,
			ifaces:         []NetInterface{{Name: "en0", Flags: activeFlags, Addrs: []netip.Prefix{mustPrefix(t, "192.168.1.5/24")}}},
			wantHasDynamic: true,
			wantBindings:   map[string]string{"wg-offline": ""},
			wantOutBind:    map[string]*string{"wg-offline": nil},
		},
		{
			name: "static bind_interface is untouched and not dynamic",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "lan-direct", "bind_interface": "en0"}
				]
			}`,
			wantHasDynamic: false,
			wantOutBind:    map[string]*string{"lan-direct": ptrString("en0")},
		},
		{
			name: "invalid auto:cidr returns error",
			configJSON: `{
				"outbounds": [
					{"type": "direct", "tag": "bad-cidr", "bind_interface": "auto:cidr:not-a-cidr"}
				]
			}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			probe := &stubInterfaceProbe{
				sockets: tc.sockets,
				ifaces:  tc.ifaces,
			}
			raw := []byte(tc.configJSON)
			resolved, bindings, hasDynamic, err := ResolveConfigInterfaces(raw, probe)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveConfigInterfaces() error = %v", err)
			}
			if hasDynamic != tc.wantHasDynamic {
				t.Fatalf("hasDynamic = %v, want %v", hasDynamic, tc.wantHasDynamic)
			}

			if len(bindings) != len(tc.wantBindings) {
				t.Fatalf("bindings = %v, want %v", bindings, tc.wantBindings)
			}
			for k, wantVal := range tc.wantBindings {
				if gotVal, ok := bindings[k]; !ok || gotVal != wantVal {
					t.Fatalf("bindings[%q] = %q (ok=%v), want %q", k, gotVal, ok, wantVal)
				}
			}

			var doc map[string]any
			if unmarshalErr := json.Unmarshal(resolved, &doc); unmarshalErr != nil {
				t.Fatalf("unmarshal resolved config error = %v", unmarshalErr)
			}

			outbounds, _ := doc["outbounds"].([]any)
			gotByTag := make(map[string]map[string]any, len(outbounds))
			for _, item := range outbounds {
				obj, _ := item.(map[string]any)
				tag, _ := obj["tag"].(string)
				gotByTag[tag] = obj
			}

			for tag, wantPtr := range tc.wantOutBind {
				obj, ok := gotByTag[tag]
				if !ok {
					t.Fatalf("missing outbound %q in resolved config", tag)
				}
				val, exists := obj["bind_interface"]
				if wantPtr == nil {
					if exists {
						t.Fatalf("outbound %q unexpectedly has bind_interface = %v", tag, val)
					}
					continue
				}
				gotStr, _ := val.(string)
				if !exists || gotStr != *wantPtr {
					t.Fatalf("outbound %q bind_interface = %q (exists=%v), want %q", tag, gotStr, exists, *wantPtr)
				}
			}
		})
	}
}

func ptrString(s string) *string {
	return &s
}
