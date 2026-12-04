package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestParseFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    Format
		wantErr error
	}{
		{name: "empty defaults to auto", input: "", want: FormatAuto},
		{name: "auto", input: "auto", want: FormatAuto},
		{name: "clash uppercase", input: "CLASH", want: FormatClash},
		{name: "ss-url", input: "ss-url", want: FormatSSURL},
		{name: "ss-url-b64", input: "ss-url-b64", want: FormatSSURLB64},
		{name: "sing-box", input: "sing-box", want: FormatSingBox},
		{name: "unknown fails explicitly", input: "v2rayn", wantErr: ErrUnsupportedFormat},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseFormat(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ParseFormat(%q) error = %v, want %v", tc.input, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseFormat(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseFormat(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestFetcherFetch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		status   int
		body     string
		maxBytes int64
		rawURL   string
		wantErr  error
	}{
		{
			name:     "valid 200 payload",
			status:   http.StatusOK,
			body:     "proxies: []",
			maxBytes: 1024,
		},
		{
			name:     "non-200 status rejected",
			status:   http.StatusBadGateway,
			body:     "bad gateway",
			maxBytes: 1024,
			wantErr:  ErrUnexpectedStatus,
		},
		{
			name:     "oversized payload rejected",
			status:   http.StatusOK,
			body:     strings.Repeat("a", 128),
			maxBytes: 64,
			wantErr:  ErrPayloadTooLarge,
		},
		{
			name:     "empty response rejected",
			status:   http.StatusOK,
			body:     "   \n\t ",
			maxBytes: 1024,
			wantErr:  ErrEmptyPayload,
		},
		{
			name:    "unsupported scheme rejected",
			rawURL:  "file:///etc/passwd",
			wantErr: ErrInvalidURL,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			targetURL := tc.rawURL
			var srv *httptest.Server
			if targetURL == "" {
				srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("User-Agent") == "" {
						t.Errorf("missing User-Agent header")
					}
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()
				targetURL = srv.URL
			}

			var client *http.Client
			if srv != nil {
				client = srv.Client()
			}
			fetcher := NewFetcher(client)
			if tc.maxBytes > 0 {
				fetcher.maxBytes = tc.maxBytes
			}

			got, err := fetcher.Fetch(context.Background(), targetURL)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Fetch() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Fetch() unexpected error: %v", err)
			}
			if string(got) != tc.body {
				t.Fatalf("Fetch() body = %q, want %q", string(got), tc.body)
			}
		})
	}
}

func TestParseClashProtocols(t *testing.T) {
	t.Parallel()

	clashYAML := `
proxies:
  - name: "🇭🇰 香港 01"
    type: ss
    server: hk1.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    udp: true
  - name: "US-VMess"
    type: vmess
    server: us1.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: cdn.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: "JP-VLESS"
    type: vless
    server: jp1.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    flow: xtls-rprx-vision
    servername: www.apple.com
    client-fingerprint: chrome
    reality-opts:
      public-key: pubkey123
      short-id: abcd
  - name: "SG-Trojan"
    type: trojan
    server: sg1.example.com
    port: 443
    password: tr-pw
    sni: sg.example.com
  - name: "TW-Hy2"
    type: hysteria2
    server: tw1.example.com
    port: 443
    ports: "20000-50000,60000-60100"
    password: hy2-pw
    sni: tw.example.com
    skip-cert-verify: true
  - name: "UK-AnyTLS"
    type: anytls
    server: uk1.example.com
    port: 443
    password: any-pw
    sni: uk.example.com
    fingerprint: firefox
  - name: "Local-Socks"
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: u1
    password: p1
  - name: "Corp-HTTP"
    type: http
    server: 10.0.0.2
    port: 8080
`

	b64YAML := base64.StdEncoding.EncodeToString([]byte(clashYAML))

	tests := []struct {
		name    string
		format  Format
		payload []byte
	}{
		{name: "plain clash yaml", format: FormatClash, payload: []byte(clashYAML)},
		{name: "base64 clash yaml", format: FormatClash, payload: []byte(b64YAML)},
		{name: "auto detects plain clash", format: FormatAuto, payload: []byte(clashYAML)},
		{name: "auto detects base64 clash", format: FormatAuto, payload: []byte(b64YAML)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res, err := Parse("demo", tc.format, tc.payload)
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if res.Format != FormatClash {
				t.Fatalf("Format = %q, want %q", res.Format, FormatClash)
			}
			if len(res.Nodes) != 8 {
				t.Fatalf("len(Nodes) = %d, want 8", len(res.Nodes))
			}

			byTag := make(map[string]map[string]any, len(res.Nodes))
			for _, node := range res.Nodes {
				tag, _ := node["tag"].(string)
				byTag[tag] = node
			}

			ssNode := byTag["demo-香港01"]
			if ssNode == nil {
				t.Fatalf("missing sanitized ss node tag demo-香港01")
			}
			if ssNode["type"] != "shadowsocks" || ssNode["network"] != "tcp" || ssNode["udp_over_tcp"] != true {
				t.Fatalf("unexpected ss node mapping: %#v", ssNode)
			}

			vmessNode := byTag["demo-US-VMess"]
			transport, _ := vmessNode["transport"].(map[string]any)
			if transport["type"] != "ws" || transport["path"] != "/ws" {
				t.Fatalf("unexpected vmess transport: %#v", transport)
			}

			vlessNode := byTag["demo-JP-VLESS"]
			tlsObj, _ := vlessNode["tls"].(map[string]any)
			reality, _ := tlsObj["reality"].(map[string]any)
			utlsObj, _ := tlsObj["utls"].(map[string]any)
			if reality["public_key"] != "pubkey123" || utlsObj["fingerprint"] != "chrome" {
				t.Fatalf("unexpected vless reality/utls: %#v", tlsObj)
			}

			hy2Node := byTag["demo-TW-Hy2"]
			gotPorts, _ := hy2Node["server_ports"].([]string)
			wantPorts := []string{"20000:50000", "60000:60100"}
			if !slices.Equal(gotPorts, wantPorts) {
				t.Fatalf("hysteria2 server_ports = %v, want %v", gotPorts, wantPorts)
			}
		})
	}
}

func TestParseURILinesAndBase64(t *testing.T) {
	t.Parallel()

	sip002User := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pass1"))
	legacySS := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pass2@legacy.example.com:8443"))
	vmessJSON, _ := json.Marshal(map[string]any{
		"ps":   "VMess-Node",
		"add":  "vm.example.com",
		"port": 443,
		"id":   "33333333-3333-3333-3333-333333333333",
		"aid":  0,
		"net":  "ws",
		"tls":  "tls",
		"sni":  "vm.example.com",
		"path": "/vm",
		"host": "vm.example.com",
	})
	vmessB64 := base64.StdEncoding.EncodeToString(vmessJSON)

	uriText := strings.Join([]string{
		"# comment line",
		"ss://" + sip002User + "@sip002.example.com:8388?udp=1#SIP002-HK",
		"ss://" + legacySS + "#Legacy-JP",
		"vmess://" + vmessB64,
		"vless://44444444-4444-4444-4444-444444444444@vl.example.com:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=pub999&sid=1234&flow=xtls-rprx-vision&type=grpc&serviceName=mygrpc#VLESS-Reality",
		"anytls://anypass@any.example.com:443?sni=any.example.com&insecure=1&fp=safari#AnyTLS-SG",
		"trojan://trpass@tr.example.com:443?sni=tr.example.com&allowInsecure=1&type=httpupgrade&path=/up&host=tr.example.com#Trojan-US",
		"hysteria2://hy2pass@hy2.example.com:443?sni=hy2.example.com&insecure=1&mport=30000-40000&alpn=h3#Hy2-TW",
	}, "\n")

	b64URI := base64.StdEncoding.EncodeToString([]byte(uriText))

	tests := []struct {
		name       string
		format     Format
		payload    []byte
		wantFormat Format
	}{
		{name: "explicit ss-url", format: FormatSSURL, payload: []byte(uriText), wantFormat: FormatSSURL},
		{name: "auto ss-url", format: FormatAuto, payload: []byte(uriText), wantFormat: FormatSSURL},
		{name: "explicit ss-url-b64", format: FormatSSURLB64, payload: []byte(b64URI), wantFormat: FormatSSURLB64},
		{name: "auto ss-url-b64", format: FormatAuto, payload: []byte(b64URI), wantFormat: FormatSSURLB64},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res, err := Parse("sub1", tc.format, tc.payload)
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if res.Format != tc.wantFormat {
				t.Fatalf("Format = %q, want %q", res.Format, tc.wantFormat)
			}
			if len(res.Nodes) != 7 {
				t.Fatalf("len(Nodes) = %d, want 7", len(res.Nodes))
			}
		})
	}
}

func TestParseSingBoxAndInvalidInputs(t *testing.T) {
	t.Parallel()

	validSingBox := `{"outbounds":[{"type":"direct","tag":"direct-out"}]}`
	missingOutbounds := `{"inbounds":[]}`

	tests := []struct {
		name    string
		format  Format
		payload string
		wantErr error
	}{
		{name: "explicit sing-box valid", format: FormatSingBox, payload: validSingBox},
		{name: "auto sing-box valid", format: FormatAuto, payload: validSingBox},
		{name: "sing-box missing outbounds", format: FormatSingBox, payload: missingOutbounds, wantErr: ErrUnsupportedFormat},
		{name: "empty payload", format: FormatAuto, payload: "   ", wantErr: ErrEmptyPayload},
		{name: "garbage auto", format: FormatAuto, payload: "not a subscription at all", wantErr: ErrUnsupportedFormat},
		{name: "empty proxies yields no valid nodes", format: FormatClash, payload: "proxies: []", wantErr: ErrNoValidNodes},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res, err := Parse("native", tc.format, []byte(tc.payload))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Parse() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if res.Format != FormatSingBox {
				t.Fatalf("Format = %q, want %q", res.Format, FormatSingBox)
			}
			if len(res.NativeConfig) == 0 {
				t.Fatalf("expected NativeConfig to be populated")
			}
		})
	}
}

func TestDedupAndFilterByTagPrefix(t *testing.T) {
	t.Parallel()

	clashYAML := `
proxies:
  - name: "🇭🇰 HK 01"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-256-gcm
    password: p1
  - name: "🇭🇰 HK 01 DuplicateAddr"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-256-gcm
    password: p2
  - name: "🇭🇰 HK 01"
    type: ss
    server: 2.2.2.2
    port: 443
    cipher: aes-256-gcm
    password: p3
  - name: "🇯🇵 JP 01"
    type: ss
    server: 3.3.3.3
    port: 443
    cipher: aes-256-gcm
    password: p4
`
	res, err := Parse("src", FormatClash, []byte(clashYAML))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("len(Nodes) after 2-pass dedup = %d, want 2", len(res.Nodes))
	}

	filtered, err := FilterByTagPrefix(res.Nodes, []string{"src-JP"})
	if err != nil {
		t.Fatalf("FilterByTagPrefix() unexpected error: %v", err)
	}
	if len(filtered) != 1 || filtered[0]["tag"] != "src-JP01" {
		t.Fatalf("unexpected filtered result: %#v", filtered)
	}

	_, err = FilterByTagPrefix(res.Nodes, []string{"src-US"})
	if !errors.Is(err, ErrNoValidNodes) {
		t.Fatalf("FilterByTagPrefix(no match) error = %v, want %v", err, ErrNoValidNodes)
	}
}
