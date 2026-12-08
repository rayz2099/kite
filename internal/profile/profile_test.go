package profile

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/rule"
)

func TestSynthesizeTemplates(t *testing.T) {
	t.Parallel()

	sampleNodes := []map[string]any{
		{
			"type":        "shadowsocks",
			"tag":         "sub-HK01",
			"server":      "hk.example.com",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "pw1",
			"network":     "tcp",
		},
		{
			"type":        "vless",
			"tag":         "sub-JP01",
			"server":      "jp.example.com",
			"server_port": 443,
			"uuid":        "11111111-1111-1111-1111-111111111111",
		},
	}

	tests := []struct {
		name       string
		platform   string
		tunEnabled bool
	}{
		{name: "darwin with tun", platform: "darwin", tunEnabled: true},
		{name: "darwin without tun", platform: "darwin", tunEnabled: false},
		{name: "windows with tun", platform: "windows", tunEnabled: true},
		{name: "windows without tun", platform: "windows", tunEnabled: false},
		{name: "linux with tun", platform: "linux", tunEnabled: true},
		{name: "linux without tun", platform: "linux", tunEnabled: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := SynthOptions{
				Platform:   tc.platform,
				TUNEnabled: tc.tunEnabled,
				Nodes:      sampleNodes,
			}
			out, err := Synthesize(opts)
			if err != nil {
				t.Fatalf("Synthesize() unexpected error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("invalid json output: %v", err)
			}

			inbounds, _ := doc["inbounds"].([]any)
			hasTUN := false
			hasMixed := false
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				if obj["tag"] == "tun-in" {
					hasTUN = true
				}
				if obj["tag"] == "mixed-in" {
					hasMixed = true
				}
			}
			if !hasMixed {
				t.Fatalf("expected mixed-in inbound to always be present")
			}
			if hasTUN != tc.tunEnabled {
				t.Fatalf("hasTUN = %v, want %v", hasTUN, tc.tunEnabled)
			}

			outbounds, _ := doc["outbounds"].([]any)
			var proxyOut, urlTestOut map[string]any
			for _, item := range outbounds {
				obj, _ := item.(map[string]any)
				outType, _ := obj["type"].(string)
				if outType == "ssh" {
					t.Fatalf("synthesized template must not contain ssh outbound: %v", obj)
				}
				if _, hasKeyPath := obj["private_key_path"]; hasKeyPath {
					t.Fatalf("synthesized template must not contain private_key_path: %v", obj)
				}
				if outType == "direct" {
					if _, hasBind := obj["bind_interface"]; hasBind {
						t.Fatalf("built-in template direct outbound must not set bind_interface: %v", obj)
					}
				}
				if obj["tag"] == "proxy-out" {
					proxyOut = obj
				}
				if obj["tag"] == "url-test-out" {
					urlTestOut = obj
				}
			}
			if proxyOut == nil || urlTestOut == nil {
				t.Fatalf("missing proxy-out or url-test-out")
			}

			proxyList, _ := proxyOut["outbounds"].([]any)
			if len(proxyList) != 4 {
				t.Fatalf("proxy-out outbounds len = %d, want 4 (%v)", len(proxyList), proxyList)
			}
			urlTestList, _ := urlTestOut["outbounds"].([]any)
			if len(urlTestList) != 2 {
				t.Fatalf("url-test-out outbounds len = %d, want 2 (%v)", len(urlTestList), urlTestList)
			}
		})
	}
}

func TestSynthesizeNativeAndErrors(t *testing.T) {
	t.Parallel()

	nativeWithTUN := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088},
			{"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"]}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}]
	}`)

	tests := []struct {
		name    string
		opts    SynthOptions
		wantErr error
		wantTUN bool
	}{
		{
			name:    "native strips tun when disabled",
			opts:    SynthOptions{Platform: "darwin", TUNEnabled: false, NativeConfig: nativeWithTUN},
			wantTUN: false,
		},
		{
			name:    "native keeps tun when enabled",
			opts:    SynthOptions{Platform: "darwin", TUNEnabled: true, NativeConfig: nativeWithTUN},
			wantTUN: true,
		},
		{
			name:    "empty nodes rejected",
			opts:    SynthOptions{Platform: "darwin", TUNEnabled: true},
			wantErr: ErrEmptyNodes,
		},
		{
			name: "unsupported platform rejected",
			opts: SynthOptions{
				Platform: "freebsd",
				Nodes:    []map[string]any{{"tag": "n1", "type": "direct"}},
			},
			wantErr: ErrUnsupportedPlatform,
		},
		{
			name: "node missing tag rejected",
			opts: SynthOptions{
				Platform: "darwin",
				Nodes:    []map[string]any{{"type": "direct"}},
			},
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "invalid native json rejected",
			opts:    SynthOptions{Platform: "darwin", NativeConfig: []byte("{bad")},
			wantErr: ErrInvalidConfig,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Synthesize(tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Synthesize() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Synthesize() unexpected error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized native config: %v", err)
			}
			inbounds, _ := doc["inbounds"].([]any)
			hasTUN := false
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				if obj["type"] == "tun" || obj["tag"] == "tun-in" {
					hasTUN = true
				}
			}
			if hasTUN != tc.wantTUN {
				t.Fatalf("hasTUN = %v, want %v", hasTUN, tc.wantTUN)
			}
		})
	}
}

func TestStripTUNInboundRuleForms(t *testing.T) {
	t.Parallel()

	nativeWithMixedRuleForms := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088},
			{"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"], "route_address": ["0.0.0.0/1"]}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}],
		"route": {
			"rules": [
				{"inbound": "tun-in", "action": "sniff"},
				{"inbound": ["tun-in"], "protocol": "dns", "action": "hijack-dns"},
				{"inbound": ["tun-in", "mixed-in"], "ip_cidr": ["10.0.0.0/8"], "outbound": "direct-out"},
				{"inbound": "mixed-in", "outbound": "direct-out"},
				{"clash_mode": "direct", "outbound": "direct-out"}
			]
		}
	}`)

	opts := SynthOptions{
		Platform:     "darwin",
		TUNEnabled:   false,
		NativeConfig: nativeWithMixedRuleForms,
	}
	out, err := Synthesize(opts)
	if err != nil {
		t.Fatalf("Synthesize() unexpected error: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}

	route, _ := doc["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules after stripping tun-in rules, got %d: %v", len(rules), rules)
	}

	firstRule, _ := rules[0].(map[string]any)
	inbounds, ok := firstRule["inbound"].([]any)
	if !ok || len(inbounds) != 1 || inbounds[0] != "mixed-in" {
		t.Fatalf("expected shared rule inbound to become [mixed-in], got %#v", firstRule["inbound"])
	}
}

func TestStoreLifecycleAndApplyDraft(t *testing.T) {
	t.Parallel()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() unexpected error: %v", err)
	}

	subs, err := store.ListSubscriptions()
	if err != nil || len(subs) != 0 {
		t.Fatalf("initial ListSubscriptions() = (%v, %v), want empty", subs, err)
	}

	added, err := store.AddSubscription(Subscription{
		Name:   "Primary",
		URL:    "https://example.com/sub",
		Format: "auto",
	})
	if err != nil {
		t.Fatalf("AddSubscription() unexpected error: %v", err)
	}
	if added.ID == "" {
		t.Fatalf("expected generated subscription ID")
	}

	if _, err := store.AddSubscription(added); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate AddSubscription() error = %v, want %v", err, ErrAlreadyExists)
	}

	now := time.Now().UTC().Truncate(time.Second)
	updated, err := store.UpdateSubscriptionMeta(added.ID, 12, now, "")
	if err != nil {
		t.Fatalf("UpdateSubscriptionMeta() unexpected error: %v", err)
	}
	if updated.NodeCount != 12 {
		t.Fatalf("NodeCount = %d, want 12", updated.NodeCount)
	}

	v1Config := []byte(`{"outbounds":[{"type":"direct","tag":"v1"}]}`)
	if err := store.SaveDraft(added.ID, v1Config); err != nil {
		t.Fatalf("SaveDraft(v1) unexpected error: %v", err)
	}
	if !store.HasDraft(added.ID) {
		t.Fatalf("expected HasDraft = true")
	}

	readBack, err := store.ReadDraft(added.ID)
	if err != nil || string(readBack) != string(v1Config) {
		t.Fatalf("ReadDraft() = (%q, %v), want %q", string(readBack), err, string(v1Config))
	}

	acceptAll := func(_ context.Context, _ []byte) error { return nil }
	if err := store.ApplyDraft(context.Background(), added.ID, acceptAll); err != nil {
		t.Fatalf("ApplyDraft(v1) unexpected error: %v", err)
	}
	if store.HasDraft(added.ID) {
		t.Fatalf("expected HasDraft = false after ApplyDraft")
	}

	applied, err := store.ReadApplied(added.ID)
	if err != nil || string(applied) != string(v1Config) {
		t.Fatalf("ReadApplied() = (%q, %v), want %q", string(applied), err, string(v1Config))
	}

	st, err := store.State()
	if err != nil || st.ActiveProfileID != added.ID || st.Mode != "rule" {
		t.Fatalf("State() = (%+v, %v), want active=%s mode=rule", st, err, added.ID)
	}

	v2Bad := []byte(`{"outbounds":[{"type":"direct","tag":"v2-bad"}]}`)
	if err := store.SaveDraft(added.ID, v2Bad); err != nil {
		t.Fatalf("SaveDraft(v2Bad) unexpected error: %v", err)
	}

	sentinelErr := errors.New("validation rejected")
	rejectAll := func(_ context.Context, _ []byte) error { return sentinelErr }
	if err := store.ApplyDraft(context.Background(), added.ID, rejectAll); !errors.Is(err, sentinelErr) {
		t.Fatalf("ApplyDraft(reject) error = %v, want %v", err, sentinelErr)
	}

	stillV1, err := store.ReadApplied(added.ID)
	if err != nil || string(stillV1) != string(v1Config) {
		t.Fatalf("failed validation corrupted applied config: got %q", string(stillV1))
	}

	if err := store.DeleteSubscription(added.ID); err != nil {
		t.Fatalf("DeleteSubscription() unexpected error: %v", err)
	}
	if store.HasDraft(added.ID) {
		t.Fatalf("expected draft to be deleted with subscription")
	}
	stAfterDel, err := store.State()
	if err != nil || stAfterDel.ActiveProfileID != "" {
		t.Fatalf("expected active profile cleared after delete, got %+v (err=%v)", stAfterDel, err)
	}
}

func TestStoreStateAndValidation(t *testing.T) {
	t.Parallel()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() unexpected error: %v", err)
	}

	tests := []struct {
		name    string
		state   State
		wantErr error
	}{
		{name: "rule mode", state: State{Mode: "rule", TUNEnabled: true, Theme: "dark", Language: "zh", MixedPort: 7890, LogLevel: "debug"}},
		{name: "global mode", state: State{Mode: "Global", TUNEnabled: false, Theme: "LIGHT", Language: "EN", MixedPort: 1088, LogLevel: "INFO"}},
		{name: "error log level", state: State{Mode: "rule", LogLevel: "ERROR"}},
		{name: "direct mode", state: State{Mode: "DIRECT"}},
		{name: "invalid mode rejected", state: State{Mode: "auto"}, wantErr: ErrInvalidMode},
		{name: "invalid theme rejected", state: State{Mode: "rule", Theme: "sepia"}, wantErr: ErrInvalidTheme},
		{name: "invalid language rejected", state: State{Mode: "rule", Language: "fr"}, wantErr: ErrInvalidLanguage},
		{name: "invalid port zero negative rejected", state: State{Mode: "rule", MixedPort: -1}, wantErr: ErrInvalidPort},
		{name: "invalid port overflow rejected", state: State{Mode: "rule", MixedPort: 70000}, wantErr: ErrInvalidPort},
		{name: "invalid log level rejected", state: State{Mode: "rule", LogLevel: "warn"}, wantErr: ErrInvalidLogLevel},
		{name: "path traversal id rejected", state: State{ActiveProfileID: "../evil", Mode: "rule"}, wantErr: ErrInvalidID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := store.SaveState(tc.state)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SaveState() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SaveState() unexpected error: %v", err)
			}
		})
	}
}

func TestSynthesizeLocalOverridesWin(t *testing.T) {
	t.Parallel()

	nativeWithDefaults := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "custom-mixed", "listen": "127.0.0.1", "listen_port": 7890, "set_system_proxy": true},
			{"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"]}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}],
		"experimental": {
			"clash_api": {
				"external_controller": "127.0.0.1:9090",
				"default_mode": "global"
			}
		}
	}`)

	sampleNodes := []map[string]any{
		{
			"type":        "shadowsocks",
			"tag":         "sub-HK01",
			"server":      "hk.example.com",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "pw1",
		},
	}

	tests := []struct {
		name            string
		opts            SynthOptions
		wantTUN         bool
		wantSystemProxy bool
		wantMixedPort   int
		wantMode        string
	}{
		{
			name: "native subscription defaults overridden by local off/port/mode",
			opts: SynthOptions{
				Platform:           "darwin",
				TUNEnabled:         false,
				SystemProxyEnabled: false,
				MixedPort:          2088,
				Mode:               "direct",
				NativeConfig:       nativeWithDefaults,
			},
			wantTUN:         false,
			wantSystemProxy: false,
			wantMixedPort:   2088,
			wantMode:        "direct",
		},
		{
			name: "native subscription keeps port when MixedPort zero but still overrides system proxy and mode",
			opts: SynthOptions{
				Platform:           "darwin",
				TUNEnabled:         true,
				SystemProxyEnabled: false,
				MixedPort:          0,
				Mode:               "rule",
				NativeConfig:       nativeWithDefaults,
			},
			wantTUN:         true,
			wantSystemProxy: false,
			wantMixedPort:   7890,
			wantMode:        "rule",
		},
		{
			name: "template synthesis applies local system proxy port and mode",
			opts: SynthOptions{
				Platform:           "darwin",
				TUNEnabled:         true,
				SystemProxyEnabled: true,
				MixedPort:          17890,
				Mode:               "global",
				Nodes:              sampleNodes,
			},
			wantTUN:         true,
			wantSystemProxy: true,
			wantMixedPort:   17890,
			wantMode:        "global",
		},
		{
			name: "linux template forces set_system_proxy false even when enabled",
			opts: SynthOptions{
				Platform:           "linux",
				TUNEnabled:         true,
				SystemProxyEnabled: true,
				MixedPort:          17890,
				Mode:               "rule",
				Nodes:              sampleNodes,
			},
			wantTUN:         true,
			wantSystemProxy: false,
			wantMixedPort:   17890,
			wantMode:        "rule",
		},
		{
			name: "linux native forces set_system_proxy false even when enabled",
			opts: SynthOptions{
				Platform:           "linux",
				TUNEnabled:         false,
				SystemProxyEnabled: true,
				MixedPort:          2088,
				Mode:               "direct",
				NativeConfig:       nativeWithDefaults,
			},
			wantTUN:         false,
			wantSystemProxy: false,
			wantMixedPort:   2088,
			wantMode:        "direct",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Synthesize(tc.opts)
			if err != nil {
				t.Fatalf("Synthesize() unexpected error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}

			inbounds, _ := doc["inbounds"].([]any)
			hasTUN := false
			var mixed map[string]any
			for _, item := range inbounds {
				obj, _ := item.(map[string]any)
				if obj["type"] == "tun" || obj["tag"] == "tun-in" {
					hasTUN = true
				}
				if obj["type"] == "mixed" {
					mixed = obj
				}
			}

			if hasTUN != tc.wantTUN {
				t.Fatalf("hasTUN = %v, want %v", hasTUN, tc.wantTUN)
			}
			if mixed == nil {
				t.Fatalf("expected mixed inbound in output")
			}
			gotSysProxy, _ := mixed["set_system_proxy"].(bool)
			if gotSysProxy != tc.wantSystemProxy {
				t.Fatalf("set_system_proxy = %v, want %v", gotSysProxy, tc.wantSystemProxy)
			}
			gotPort, _ := mixed["listen_port"].(float64)
			if int(gotPort) != tc.wantMixedPort {
				t.Fatalf("listen_port = %v, want %d", gotPort, tc.wantMixedPort)
			}

			exp, _ := doc["experimental"].(map[string]any)
			clashAPI, _ := exp["clash_api"].(map[string]any)
			if ctrl, exists := clashAPI["external_controller"]; exists && ctrl != "" {
				t.Fatalf("expected external_controller to be removed, got %v", ctrl)
			}
			gotMode, _ := clashAPI["default_mode"].(string)
			if gotMode != tc.wantMode {
				t.Fatalf("default_mode = %q, want %q", gotMode, tc.wantMode)
			}
		})
	}
}

func TestSynthesizeCacheFilePathOverride(t *testing.T) {
	t.Parallel()

	dataDir := filepath.Join(t.TempDir(), "Kite")
	wantCachePath := filepath.Join(dataDir, "cache.db")

	nativeRelativeCache := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}],
		"experimental": {
			"cache_file": {
				"enabled": true,
				"path": "cache.db"
			}
		}
	}`)

	nativeCustomCache := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}],
		"experimental": {
			"cache_file": {
				"enabled": true,
				"path": "/var/db/custom.db"
			}
		}
	}`)

	sampleNodes := []map[string]any{
		{
			"type":        "shadowsocks",
			"tag":         "sub-HK01",
			"server":      "hk.example.com",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "pw1",
		},
	}

	tests := []struct {
		name     string
		opts     SynthOptions
		wantPath string
	}{
		{
			name: "native relative cache.db overridden to dataDir",
			opts: SynthOptions{
				Platform:     "darwin",
				DataDir:      dataDir,
				NativeConfig: nativeRelativeCache,
			},
			wantPath: wantCachePath,
		},
		{
			name: "native custom absolute cache path overridden to dataDir",
			opts: SynthOptions{
				Platform:     "darwin",
				DataDir:      dataDir,
				NativeConfig: nativeCustomCache,
			},
			wantPath: wantCachePath,
		},
		{
			name: "darwin template cache.db overridden to dataDir",
			opts: SynthOptions{
				Platform:   "darwin",
				TUNEnabled: true,
				DataDir:    dataDir,
				Nodes:      sampleNodes,
			},
			wantPath: wantCachePath,
		},
		{
			name: "windows template cache.db overridden to dataDir",
			opts: SynthOptions{
				Platform:   "windows",
				TUNEnabled: true,
				DataDir:    dataDir,
				Nodes:      sampleNodes,
			},
			wantPath: wantCachePath,
		},
		{
			name: "linux template cache.db overridden to dataDir",
			opts: SynthOptions{
				Platform:   "linux",
				TUNEnabled: true,
				DataDir:    dataDir,
				Nodes:      sampleNodes,
			},
			wantPath: wantCachePath,
		},
		{
			name: "empty DataDir leaves template cache.db untouched",
			opts: SynthOptions{
				Platform:   "darwin",
				TUNEnabled: true,
				Nodes:      sampleNodes,
			},
			wantPath: "cache.db",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Synthesize(tc.opts)
			if err != nil {
				t.Fatalf("Synthesize() unexpected error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}

			exp, _ := doc["experimental"].(map[string]any)
			cacheFile, _ := exp["cache_file"].(map[string]any)
			gotPath, _ := cacheFile["path"].(string)
			if gotPath != tc.wantPath {
				t.Fatalf("experimental.cache_file.path = %q, want %q", gotPath, tc.wantPath)
			}
		})
	}
}

func TestStoreSubscriptionUseProxy(t *testing.T) {
	t.Parallel()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	added, err := store.AddSubscription(Subscription{
		Name:     "Proxied",
		URL:      "https://example.com/sub",
		Format:   "clash",
		UseProxy: true,
	})
	if err != nil {
		t.Fatalf("AddSubscription() error: %v", err)
	}
	if !added.UseProxy {
		t.Fatalf("added.UseProxy = false, want true")
	}

	updated, err := store.SetSubscriptionProxy(added.ID, false)
	if err != nil {
		t.Fatalf("SetSubscriptionProxy(false) error: %v", err)
	}
	if updated.UseProxy {
		t.Fatalf("updated.UseProxy = true, want false")
	}

	subs, err := store.ListSubscriptions()
	if err != nil {
		t.Fatalf("ListSubscriptions() error: %v", err)
	}
	if len(subs) != 1 || subs[0].UseProxy {
		t.Fatalf("persisted UseProxy = %v, want false", subs[0].UseProxy)
	}

	if _, err := store.SetSubscriptionProxy("missing-id", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetSubscriptionProxy(missing) err = %v, want %v", err, ErrNotFound)
	}
}

func TestSynthesizeAllowLANOverride(t *testing.T) {
	t.Parallel()

	nativeConfig := []byte(`{
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 1088}
		],
		"outbounds": [{"type": "direct", "tag": "direct-out"}]
	}`)

	tests := []struct {
		name       string
		allowLAN   bool
		wantListen string
	}{
		{
			name:       "allowLan false forces loopback override",
			allowLAN:   false,
			wantListen: "127.0.0.1",
		},
		{
			name:       "allowLan true binds all interfaces",
			allowLAN:   true,
			wantListen: "0.0.0.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := SynthOptions{
				Platform:     "darwin",
				AllowLAN:     tc.allowLAN,
				NativeConfig: nativeConfig,
			}
			out, err := Synthesize(opts)
			if err != nil {
				t.Fatalf("Synthesize() unexpected error: %v", err)
			}

			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal synthesized config: %v", err)
			}
			inbounds, _ := doc["inbounds"].([]any)
			mixedObj, _ := inbounds[0].(map[string]any)
			gotListen, _ := mixedObj["listen"].(string)
			if gotListen != tc.wantListen {
				t.Fatalf("mixed-in listen = %q, want %q", gotListen, tc.wantListen)
			}
		})
	}
}

func TestSubscriptionUsesKiteRulesAndStoreToggle(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	cases := []struct {
		name string
		sub  Subscription
		want bool
	}{
		{name: "clash defaults true", sub: Subscription{Format: "clash"}, want: true},
		{name: "ss-url defaults true", sub: Subscription{Format: "ss-url"}, want: true},
		{name: "sing-box defaults false", sub: Subscription{Format: "sing-box"}, want: false},
		{name: "sing-box explicit true", sub: Subscription{Format: "sing-box", UseKiteRules: boolPtr(true)}, want: true},
		{name: "clash explicit false", sub: Subscription{Format: "clash", UseKiteRules: boolPtr(false)}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.sub.UsesKiteRules(); got != tc.want {
				t.Fatalf("UsesKiteRules() = %v, want %v", got, tc.want)
			}
		})
	}

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saved, err := store.AddSubscription(Subscription{
		Name:   "native",
		URL:    "https://example.com/sb.json",
		Format: "sing-box",
	})
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	if saved.UsesKiteRules() {
		t.Fatalf("expected sing-box subscription to default UsesKiteRules=false")
	}

	updated, err := store.SetSubscriptionKiteRules(saved.ID, true)
	if err != nil {
		t.Fatalf("SetSubscriptionKiteRules: %v", err)
	}
	if !updated.UsesKiteRules() {
		t.Fatalf("expected UsesKiteRules=true after toggle")
	}
}

func TestSynthesizeKiteRulesAirportAndNative(t *testing.T) {
	t.Parallel()

	ruleCfg := rule.DefaultConfig()
	ruleCfg.CustomRules = []rule.CustomRule{
		{
			ID:        "r1",
			Enabled:   true,
			MatchType: rule.MatchDomainSuffix,
			Value:     "corp.example.com",
			Action:    rule.ActionDirect,
		},
	}
	dnsCfg := dns.DefaultConfig()
	dnsCfg.Hosts = []dns.HostEntry{{Domain: "dev.local", IP: "127.0.0.1"}}
	ruleSets := []map[string]any{
		{"type": "local", "tag": "geoip-cn", "format": "binary", "path": "/tmp/geoip-cn.srs"},
		{"type": "local", "tag": "geosite-cn", "format": "binary", "path": "/tmp/geosite-cn.srs"},
		{"type": "local", "tag": "my-rs", "format": "source", "path": "/tmp/my-rs.json"},
	}
	customRefs := []rule.CustomRuleSetRef{{Tag: "my-rs", Action: rule.ActionProxy}}

	t.Run("airport subscription with UseKiteRules=true", func(t *testing.T) {
		t.Parallel()

		opts := SynthOptions{
			Platform:   "darwin",
			TUNEnabled: true,
			Nodes: []map[string]any{
				{
					"type":        "shadowsocks",
					"tag":         "HK-01",
					"server":      "hk.example.com",
					"server_port": 8388,
					"method":      "aes-256-gcm",
					"password":    "pw",
				},
			},
			UseKiteRules:      true,
			RuleConfig:        &ruleCfg,
			DNSConfig:         &dnsCfg,
			RuleSets:          ruleSets,
			CustomRuleSetRefs: customRefs,
		}
		out, err := Synthesize(opts)
		if err != nil {
			t.Fatalf("Synthesize: %v", err)
		}

		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		dnsObj, _ := doc["dns"].(map[string]any)
		if dnsObj["final"] != dns.ServerTagRemote {
			t.Fatalf("dns.final = %v, want %q", dnsObj["final"], dns.ServerTagRemote)
		}
		routeObj, _ := doc["route"].(map[string]any)
		if routeObj["default_domain_resolver"] != dns.ServerTagDial {
			t.Fatalf("route.default_domain_resolver = %v, want %q", routeObj["default_domain_resolver"], dns.ServerTagDial)
		}
		rsList, _ := routeObj["rule_set"].([]any)
		if len(rsList) != 3 {
			t.Fatalf("route.rule_set len = %d, want 3", len(rsList))
		}
	})

	nativeJSON := []byte(`{
		"dns": {"final": "custom-native-dns", "servers": [{"tag": "custom-native-dns", "type": "local"}]},
		"inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1088}],
		"outbounds": [
			{"type": "direct", "tag": "my-direct"},
			{"type": "shadowsocks", "tag": "JP-01", "server": "jp.example.com", "server_port": 8388, "method": "aes-256-gcm", "password": "pw"}
		],
		"route": {"final": "my-direct", "rules": []}
	}`)

	t.Run("native sing-box JSON with UseKiteRules=false preserves native dns and route", func(t *testing.T) {
		t.Parallel()

		opts := SynthOptions{
			Platform:     "darwin",
			TUNEnabled:   false,
			NativeConfig: nativeJSON,
			UseKiteRules: false,
			RuleConfig:   &ruleCfg,
			DNSConfig:    &dnsCfg,
		}
		out, err := Synthesize(opts)
		if err != nil {
			t.Fatalf("Synthesize: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		dnsObj, _ := doc["dns"].(map[string]any)
		if dnsObj["final"] != "custom-native-dns" {
			t.Fatalf("expected native dns.final preserved, got %v", dnsObj["final"])
		}
		routeObj, _ := doc["route"].(map[string]any)
		if routeObj["final"] != "my-direct" {
			t.Fatalf("expected native route.final preserved, got %v", routeObj["final"])
		}
	})

	t.Run("native sing-box JSON with UseKiteRules=true replaces dns/route and ensures kite outbounds", func(t *testing.T) {
		t.Parallel()

		opts := SynthOptions{
			Platform:          "windows",
			TUNEnabled:        true,
			NativeConfig:      nativeJSON,
			UseKiteRules:      true,
			RuleConfig:        &ruleCfg,
			DNSConfig:         &dnsCfg,
			RuleSets:          ruleSets,
			CustomRuleSetRefs: customRefs,
		}
		out, err := Synthesize(opts)
		if err != nil {
			t.Fatalf("Synthesize: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		dnsObj, _ := doc["dns"].(map[string]any)
		if dnsObj["final"] != dns.ServerTagRemote {
			t.Fatalf("dns.final = %v, want %q", dnsObj["final"], dns.ServerTagRemote)
		}
		routeObj, _ := doc["route"].(map[string]any)
		if routeObj["final"] != rule.OutboundProxy {
			t.Fatalf("route.final = %v, want %q", routeObj["final"], rule.OutboundProxy)
		}

		outbounds, _ := doc["outbounds"].([]any)
		tags := make(map[string]bool, len(outbounds))
		for _, item := range outbounds {
			obj, _ := item.(map[string]any)
			if tag, ok := obj["tag"].(string); ok {
				tags[tag] = true
			}
		}
		for _, required := range []string{rule.OutboundDirect, "url-test-out", rule.OutboundProxy} {
			if !tags[required] {
				t.Fatalf("missing required outbound %q in %v", required, tags)
			}
		}
	})
}
