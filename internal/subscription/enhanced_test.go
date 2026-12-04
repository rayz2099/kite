package subscription

import (
	"errors"
	"slices"
	"testing"
)

func TestInfoNodeFilteringAndCustomExclude(t *testing.T) {
	t.Parallel()

	yamlPayload := []byte(`
proxies:
  - name: "剩余流量：120 GB"
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "套餐到期：2027-01-01"
    type: ss
    server: 198.51.100.2
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "Traffic Reset: 5 days"
    type: ss
    server: 198.51.100.3
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "HK-01"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: "US-Backup-02"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: secret
`)

	t.Run("default filters airport info dummy nodes", func(t *testing.T) {
		t.Parallel()
		res, err := Parse("Demo", FormatAuto, yamlPayload)
		if err != nil {
			t.Fatalf("Parse error = %v", err)
		}
		if len(res.Nodes) != 2 {
			t.Fatalf("len(Nodes) = %d, want 2 (%v)", len(res.Nodes), res.Nodes)
		}
	})

	t.Run("custom exclude regex filters matching nodes", func(t *testing.T) {
		t.Parallel()
		opts := ParseOptions{ExcludePattern: `(?i)backup`}
		res, err := ParseWithOptions("Demo", FormatAuto, yamlPayload, opts)
		if err != nil {
			t.Fatalf("ParseWithOptions error = %v", err)
		}
		if len(res.Nodes) != 1 || res.Nodes[0]["tag"] != "Demo-HK-01" {
			t.Fatalf("Nodes = %+v, want only Demo-HK-01", res.Nodes)
		}
	})

	t.Run("invalid exclude regex returns ErrInvalidExcludePattern", func(t *testing.T) {
		t.Parallel()
		opts := ParseOptions{ExcludePattern: `[unclosed`}
		_, err := ParseWithOptions("Demo", FormatAuto, yamlPayload, opts)
		if !errors.Is(err, ErrInvalidExcludePattern) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidExcludePattern)
		}
	})
}

func TestTUICAndSIP008AndSSPluginAndClashMeta(t *testing.T) {
	t.Parallel()

	t.Run("tuic uri parsing", func(t *testing.T) {
		t.Parallel()
		uri := "tuic://11111111-2222-3333-4444-555555555555:my-pass@tuic.example.com:443?congestion_control=bbr&alpn=h3,h2&sni=cdn.example.com&udp_relay_mode=native&allow_insecure=1#TUIC-JP"
		res, err := Parse("Sub", FormatAuto, []byte(uri))
		if err != nil {
			t.Fatalf("Parse(tuic uri) error = %v", err)
		}
		if len(res.Nodes) != 1 {
			t.Fatalf("len(Nodes) = %d, want 1", len(res.Nodes))
		}
		n := res.Nodes[0]
		if n["type"] != "tuic" || n["uuid"] != "11111111-2222-3333-4444-555555555555" || n["password"] != "my-pass" {
			t.Fatalf("unexpected tuic node core fields: %+v", n)
		}
		if n["congestion_control"] != "bbr" || n["udp_relay_mode"] != "native" {
			t.Fatalf("unexpected tuic congestion/udp fields: %+v", n)
		}
		tlsObj, ok := n["tls"].(map[string]any)
		if !ok || tlsObj["server_name"] != "cdn.example.com" || tlsObj["insecure"] != true {
			t.Fatalf("unexpected tuic tls: %+v", n["tls"])
		}
		alpn, ok := tlsObj["alpn"].([]string)
		if !ok || !slices.Equal(alpn, []string{"h3", "h2"}) {
			t.Fatalf("unexpected tuic alpn: %#v", tlsObj["alpn"])
		}
	})

	t.Run("sip008 json auto-detection and parsing", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{
			"version": 1,
			"servers": [
				{
					"id": "srv-1",
					"remarks": "SIP-HK",
					"server": "198.51.100.20",
					"server_port": 8388,
					"password": "secret",
					"method": "aes-256-gcm",
					"plugin": "obfs-local",
					"plugin_opts": "obfs=http;obfs-host=edge.example.com"
				}
			]
		}`)
		res, err := Parse("SIP", FormatAuto, payload)
		if err != nil {
			t.Fatalf("Parse(sip008) error = %v", err)
		}
		if res.Format != FormatSIP008 {
			t.Fatalf("Format = %q, want %q", res.Format, FormatSIP008)
		}
		if len(res.Nodes) != 1 {
			t.Fatalf("len(Nodes) = %d, want 1", len(res.Nodes))
		}
		n := res.Nodes[0]
		if n["type"] != "shadowsocks" || n["method"] != "aes-256-gcm" || n["plugin"] != "obfs-local" || n["plugin_opts"] != "obfs=http;obfs-host=edge.example.com" {
			t.Fatalf("unexpected sip008 node: %+v", n)
		}
	})

	t.Run("ss sip002 plugin query parsing", func(t *testing.T) {
		t.Parallel()
		uri := "ss://YWVzLTEyOC1nY206c2VjcmV0@198.51.100.30:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Obfs"
		res, err := Parse("URI", FormatAuto, []byte(uri))
		if err != nil {
			t.Fatalf("Parse(ss plugin) error = %v", err)
		}
		n := res.Nodes[0]
		if n["plugin"] != "obfs-local" || n["plugin_opts"] != "obfs=http;obfs-host=cdn.example.com" {
			t.Fatalf("unexpected ss plugin fields: plugin=%v plugin_opts=%v", n["plugin"], n["plugin_opts"])
		}
	})

	t.Run("clash meta complete transport tls and tuic hysteria2 fields", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`
proxies:
  - name: "SS-YAML-Obfs"
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: http
      host: obfs.example.com
  - name: "VMess-WS"
    type: vmess
    server: 198.51.100.41
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    skip-cert-verify: true
    client-fingerprint: chrome
    alpn: [h2, http/1.1]
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: ws.example.com
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
  - name: "VLESS-HTTPUpgrade"
    type: vless
    server: 198.51.100.42
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: hu.example.com
    network: ws
    ws-opts:
      path: /upgrade
      headers:
        Host: hu.example.com
      v2ray-http-upgrade: true
  - name: "Hy2-Full"
    type: hysteria2
    server: 198.51.100.43
    port: 443
    ports: 20000-30000
    password: hy2-password
    sni: hy2.example.com
    skip-cert-verify: false
    obfs: salamander
    obfs-password: sal-secret
    up: "50 Mbps"
    down: "1 Gbps"
  - name: "TUIC-YAML"
    type: tuic
    server: 198.51.100.44
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: tuic-password
    congestion-control: bbr
    udp-relay-mode: quic
    reduce-rtt: true
    sni: tuic.example.com
    alpn: [h3]
`)
		res, err := Parse("Meta", FormatClash, payload)
		if err != nil {
			t.Fatalf("Parse(clash meta) error = %v", err)
		}
		if len(res.Nodes) != 5 {
			t.Fatalf("len(Nodes) = %d, want 5", len(res.Nodes))
		}

		byTag := make(map[string]map[string]any, len(res.Nodes))
		for _, n := range res.Nodes {
			tag, _ := n["tag"].(string)
			byTag[tag] = n
		}

		ssNode := byTag["Meta-SS-YAML-Obfs"]
		if ssNode["plugin_opts"] != "obfs-host=obfs.example.com;obfs=http" {
			t.Fatalf("ss yaml plugin_opts = %v", ssNode["plugin_opts"])
		}

		vmNode := byTag["Meta-VMess-WS"]
		vmTLS, _ := vmNode["tls"].(map[string]any)
		vmUTLS, _ := vmTLS["utls"].(map[string]any)
		if vmUTLS["fingerprint"] != "chrome" {
			t.Fatalf("vmess utls = %+v", vmTLS)
		}
		vmTr, _ := vmNode["transport"].(map[string]any)
		if vmTr["type"] != "ws" || vmTr["max_early_data"] != 2048 || vmTr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
			t.Fatalf("vmess ws transport = %+v", vmTr)
		}

		huNode := byTag["Meta-VLESS-HTTPUpgrade"]
		huTr, _ := huNode["transport"].(map[string]any)
		if huTr["type"] != "httpupgrade" || huTr["path"] != "/upgrade" || huTr["host"] != "hu.example.com" {
			t.Fatalf("vless httpupgrade transport = %+v", huTr)
		}

		hy2Node := byTag["Meta-Hy2-Full"]
		if hy2Node["up_mbps"] != 50 || hy2Node["down_mbps"] != 1000 {
			t.Fatalf("hysteria2 bandwidth = up:%v down:%v, want 50/1000", hy2Node["up_mbps"], hy2Node["down_mbps"])
		}

		tuicNode := byTag["Meta-TUIC-YAML"]
		if tuicNode["type"] != "tuic" || tuicNode["congestion_control"] != "bbr" || tuicNode["udp_relay_mode"] != "quic" || tuicNode["zero_rtt_handshake"] != true {
			t.Fatalf("tuic yaml node = %+v", tuicNode)
		}
	})
}
