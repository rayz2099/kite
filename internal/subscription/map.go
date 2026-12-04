package subscription

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type hostPortKey struct {
	server string
	port   int
}

// sanitizeTag 清理节点名称中的 Emoji 与控制字符，确保 sing-box 出站 tag 稳定且可读。
func sanitizeTag(sourceName, nodeName string) string {
	cleanName := cleanIdentifier(nodeName)
	cleanSource := cleanIdentifier(sourceName)
	if cleanSource == "" {
		return cleanName
	}
	if cleanName == "" {
		return cleanSource
	}
	return cleanSource + "-" + cleanName
}

func cleanIdentifier(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isAllowedTagRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isAllowedTagRune(r rune) bool {
	isASCIIAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
	isPunct := r == '.' || r == '_' || r == '-'
	isCJK := r >= 0x4E00 && r <= 0x9FA5
	return isASCIIAlnum || isPunct || isCJK
}

// dedupeNodes 执行两轮去重：先按 (server, port) 去重，再按 tag 去重，避免重复出站导致内核加载冲突。
func dedupeNodes(nodes []rawNode) []rawNode {
	seenAddr := make(map[hostPortKey]struct{}, len(nodes))
	pass1 := make([]rawNode, 0, len(nodes))
	for _, n := range nodes {
		key := hostPortKey{server: n.server, port: n.port}
		if _, exists := seenAddr[key]; exists {
			continue
		}
		seenAddr[key] = struct{}{}
		pass1 = append(pass1, n)
	}

	seenTag := make(map[string]struct{}, len(pass1))
	pass2 := make([]rawNode, 0, len(pass1))
	for _, n := range pass1 {
		if _, exists := seenTag[n.tag]; exists {
			continue
		}
		seenTag[n.tag] = struct{}{}
		pass2 = append(pass2, n)
	}

	return pass2
}

// FilterByTagPrefix 按 tag 前缀过滤出站列表；显式指定前缀但无命中时直接报错，禁止静默回退为空集。
func FilterByTagPrefix(nodes []map[string]any, prefixes []string) ([]map[string]any, error) {
	active := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if p != "" {
			active = append(active, p)
		}
	}
	if len(active) == 0 {
		return nodes, nil
	}

	filtered := make([]map[string]any, 0, len(nodes))
	for _, node := range nodes {
		tag, ok := node["tag"].(string)
		if !ok {
			continue
		}
		if hasAnyPrefix(tag, active) {
			filtered = append(filtered, node)
		}
	}

	if len(filtered) == 0 {
		joined := strings.Join(active, ", ")
		return nil, fmt.Errorf("filter nodes by prefix [%s]: %w", joined, ErrNoValidNodes)
	}
	return filtered, nil
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func mapNodeToOutbound(n rawNode) (map[string]any, error) {
	target := map[string]any{
		"tag":         n.tag,
		"server":      n.server,
		"server_port": n.port,
	}

	switch n.kind {
	case "ss", "shadowsocks":
		return mapShadowsocks(target, n.fields), nil
	case "vmess":
		return mapVMess(target, n.fields), nil
	case "vless":
		return mapVLESS(target, n.fields), nil
	case "trojan":
		return mapTrojan(target, n.fields), nil
	case "hysteria2", "hy2":
		return mapHysteria2(target, n.fields), nil
	case "tuic":
		return mapTUIC(target, n.fields), nil
	case "anytls":
		return mapAnyTLS(target, n.fields), nil
	case "socks", "socks5":
		return mapSocks(target, n.fields), nil
	case "http":
		return mapHTTP(target, n.fields), nil
	default:
		return nil, fmt.Errorf("map outbound protocol %q: %w", n.kind, ErrUnsupportedFormat)
	}
}

func mapShadowsocks(target, raw map[string]any) map[string]any {
	target["type"] = "shadowsocks"
	target["password"] = stringField(raw, "password")
	target["method"] = cmp.Or(stringField(raw, "cipher"), stringField(raw, "method"))
	// 规避上游 sing-shadowsocks2 UDP 路径异常，统一限定 TCP 并按需启用 udp_over_tcp。
	target["network"] = "tcp"
	if boolField(raw, "udp") {
		target["udp_over_tcp"] = true
	}

	if plugin := stringField(raw, "plugin"); plugin != "" {
		target["plugin"] = plugin
		rawOpts := raw["plugin-opts"]
		if rawOpts == nil {
			rawOpts = raw["plugin_opts"]
		}
		if optsStr := formatPluginOpts(plugin, rawOpts); optsStr != "" {
			target["plugin_opts"] = optsStr
		}
	}
	return target
}

func mapVMess(target, raw map[string]any) map[string]any {
	target["type"] = "vmess"
	target["uuid"] = stringField(raw, "uuid")
	target["security"] = cmp.Or(stringField(raw, "cipher"), "auto")
	target["alter_id"] = intField(raw, "alterId")
	target["global_padding"] = false
	target["authenticated_length"] = true

	if boolField(raw, "tls") {
		sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
		if sni == "" {
			if hdr, ok := raw["header"].(map[string]any); ok {
				sni = stringField(hdr, "host")
			}
		}
		if sni == "" {
			sni = stringField(raw, "host")
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"insecure":    boolField(raw, "skip-cert-verify") || boolField(raw, "insecure"),
			"server_name": sni,
		}
		if alpn := parseALPN(raw["alpn"]); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		fp := cmp.Or(stringField(raw, "fingerprint"), stringField(raw, "client-fingerprint"))
		if fp != "" {
			tlsObj["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}
		target["tls"] = tlsObj
	}

	transport := buildTransport(raw)
	if transport != nil {
		target["transport"] = transport
	}
	return target
}

func mapVLESS(target, raw map[string]any) map[string]any {
	target["type"] = "vless"
	target["uuid"] = stringField(raw, "uuid")

	if flow := stringField(raw, "flow"); flow != "" {
		target["flow"] = flow
	}

	realityOpts, hasReality := raw["reality-opts"].(map[string]any)
	rawSec := strings.ToLower(strings.TrimSpace(stringField(raw, "security")))
	security := "none"
	switch {
	case rawSec != "":
		security = rawSec
	case hasReality && len(realityOpts) > 0:
		security = "reality"
	case boolField(raw, "tls"):
		security = "tls"
	}

	if security == "tls" || security == "reality" {
		sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
		tlsObj := map[string]any{
			"enabled":     true,
			"insecure":    boolField(raw, "insecure") || boolField(raw, "skip-cert-verify"),
			"server_name": sni,
		}

		if alpn := parseALPN(raw["alpn"]); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}

		fp := cmp.Or(stringField(raw, "fingerprint"), stringField(raw, "client-fingerprint"))
		if fp != "" {
			tlsObj["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}

		if security == "reality" {
			pubKey := cmp.Or(stringField(raw, "public_key"), stringField(realityOpts, "public-key"))
			shortID := cmp.Or(stringField(raw, "short_id"), stringField(realityOpts, "short-id"))
			tlsObj["reality"] = map[string]any{
				"enabled":    true,
				"public_key": pubKey,
				"short_id":   shortID,
			}
		}
		target["tls"] = tlsObj
	}

	if transport := buildTransport(raw); transport != nil {
		target["transport"] = transport
	}
	return target
}

func mapTrojan(target, raw map[string]any) map[string]any {
	target["type"] = "trojan"
	target["password"] = stringField(raw, "password")

	sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
	insecure := true
	if _, hasSkip := raw["skip-cert-verify"]; hasSkip {
		insecure = boolField(raw, "skip-cert-verify")
	} else if _, hasIns := raw["insecure"]; hasIns {
		insecure = boolField(raw, "insecure")
	}

	tlsObj := map[string]any{
		"enabled":     true,
		"insecure":    insecure,
		"server_name": sni,
	}
	if alpn := parseALPN(raw["alpn"]); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	fp := cmp.Or(stringField(raw, "fingerprint"), stringField(raw, "client-fingerprint"))
	if fp != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	target["tls"] = tlsObj
	target["multiplex"] = map[string]any{"enabled": false}

	if transport := buildTransport(raw); transport != nil {
		target["transport"] = transport
	}
	return target
}

func mapHysteria2(target, raw map[string]any) map[string]any {
	target["type"] = "hysteria2"
	target["password"] = stringField(raw, "password")

	serverPorts := normalizeServerPorts(raw["ports"])
	if len(serverPorts) > 0 {
		target["server_ports"] = serverPorts
	}

	sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
	tlsObj := map[string]any{
		"enabled":     true,
		"insecure":    boolField(raw, "insecure") || boolField(raw, "skip-cert-verify"),
		"server_name": sni,
	}
	if alpn := parseALPN(raw["alpn"]); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	target["tls"] = tlsObj

	if obfsType := stringField(raw, "obfs"); obfsType != "" {
		obfsObj := map[string]any{"type": obfsType}
		if obfsPass := stringField(raw, "obfs-password"); obfsPass != "" {
			obfsObj["password"] = obfsPass
		}
		target["obfs"] = obfsObj
	}
	if upMbps := parseMbps(raw["up"]); upMbps > 0 {
		target["up_mbps"] = upMbps
	}
	if downMbps := parseMbps(raw["down"]); downMbps > 0 {
		target["down_mbps"] = downMbps
	}
	return target
}

func mapTUIC(target, raw map[string]any) map[string]any {
	target["type"] = "tuic"
	target["uuid"] = stringField(raw, "uuid")
	if pass := stringField(raw, "password"); pass != "" {
		target["password"] = pass
	}
	if cc := cmp.Or(stringField(raw, "congestion_control"), stringField(raw, "congestion-control")); cc != "" {
		target["congestion_control"] = cc
	}
	if relay := cmp.Or(stringField(raw, "udp_relay_mode"), stringField(raw, "udp-relay-mode")); relay != "" {
		target["udp_relay_mode"] = relay
	}
	if boolField(raw, "zero_rtt_handshake") || boolField(raw, "reduce-rtt") || boolField(raw, "reduce_rtt") {
		target["zero_rtt_handshake"] = true
	}

	sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
	tlsObj := map[string]any{
		"enabled":     true,
		"insecure":    boolField(raw, "insecure") || boolField(raw, "skip-cert-verify") || boolField(raw, "allow_insecure"),
		"server_name": sni,
	}
	if alpn := parseALPN(raw["alpn"]); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	target["tls"] = tlsObj
	return target
}

func mapAnyTLS(target, raw map[string]any) map[string]any {
	target["type"] = "anytls"
	target["password"] = stringField(raw, "password")

	sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
	tlsObj := map[string]any{
		"enabled":     true,
		"insecure":    boolField(raw, "insecure") || boolField(raw, "skip-cert-verify"),
		"server_name": sni,
	}
	fp := cmp.Or(stringField(raw, "fingerprint"), stringField(raw, "client-fingerprint"))
	if fp != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	target["tls"] = tlsObj
	return target
}

func mapSocks(target, raw map[string]any) map[string]any {
	target["type"] = "socks"
	target["version"] = "5"
	target["username"] = stringField(raw, "username")
	target["password"] = stringField(raw, "password")
	return target
}

func mapHTTP(target, raw map[string]any) map[string]any {
	target["type"] = "http"
	if user := stringField(raw, "username"); user != "" {
		target["username"] = user
	}
	if pass := stringField(raw, "password"); pass != "" {
		target["password"] = pass
	}
	if boolField(raw, "tls") {
		sni := cmp.Or(stringField(raw, "sni"), stringField(raw, "servername"))
		target["tls"] = map[string]any{
			"enabled":     true,
			"insecure":    boolField(raw, "insecure") || boolField(raw, "skip-cert-verify"),
			"server_name": sni,
		}
	}
	return target
}

func buildTransport(raw map[string]any) map[string]any {
	network := strings.ToLower(strings.TrimSpace(stringField(raw, "network")))
	switch network {
	case "ws":
		path := stringField(raw, "path")
		hostHeader := stringField(raw, "host")
		var (
			maxEarlyData     int
			earlyDataHeader  string
			useHTTPUpgrade   bool
		)
		if wsOpts, ok := raw["ws-opts"].(map[string]any); ok {
			path = cmp.Or(path, stringField(wsOpts, "path"))
			if hdrs, ok := wsOpts["headers"].(map[string]any); ok {
				hostHeader = cmp.Or(hostHeader, stringField(hdrs, "Host"), stringField(hdrs, "host"))
			}
			maxEarlyData = intField(wsOpts, "max-early-data")
			earlyDataHeader = stringField(wsOpts, "early-data-header-name")
			useHTTPUpgrade = boolField(wsOpts, "v2ray-http-upgrade")
		}
		if useHTTPUpgrade {
			transport := map[string]any{"type": "httpupgrade"}
			if path != "" {
				transport["path"] = path
			}
			if hostHeader != "" {
				transport["host"] = hostHeader
			}
			return transport
		}
		transport := map[string]any{"type": "ws"}
		if path != "" {
			transport["path"] = path
		}
		if hostHeader != "" {
			transport["headers"] = map[string]any{"Host": hostHeader}
		}
		if maxEarlyData > 0 {
			transport["max_early_data"] = maxEarlyData
			if earlyDataHeader != "" {
				transport["early_data_header_name"] = earlyDataHeader
			}
		}
		return transport

	case "grpc":
		transport := map[string]any{"type": "grpc"}
		svcName := stringField(raw, "service_name")
		if grpcOpts, ok := raw["grpc-opts"].(map[string]any); ok {
			svcName = cmp.Or(svcName, stringField(grpcOpts, "grpc-service-name"))
		}
		if svcName != "" {
			transport["service_name"] = svcName
		}
		return transport

	case "httpupgrade":
		transport := map[string]any{"type": "httpupgrade"}
		path := stringField(raw, "path")
		hostHeader := stringField(raw, "host")
		if opts, ok := raw["httpupgrade-opts"].(map[string]any); ok {
			path = cmp.Or(path, stringField(opts, "path"))
			hostHeader = cmp.Or(hostHeader, stringField(opts, "host"))
			if hdrs, ok := opts["headers"].(map[string]any); ok {
				hostHeader = cmp.Or(hostHeader, stringField(hdrs, "Host"), stringField(hdrs, "host"))
			}
		}
		if path != "" {
			transport["path"] = path
		}
		if hostHeader != "" {
			transport["host"] = hostHeader
		}
		return transport

	default:
		return nil
	}
}

func parseALPN(val any) []string {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			text := strings.TrimSpace(fmt.Sprintf("%v", item))
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			text := strings.TrimSpace(item)
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	case string:
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			text := strings.TrimSpace(part)
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

// normalizeServerPorts 将 Clash 端口跳跃范围（如 20000-50000）转为 sing-box 要求的冒号格式（20000:50000）。
func normalizeServerPorts(val any) []string {
	if val == nil {
		return nil
	}
	var items []string
	switch v := val.(type) {
	case []any:
		for _, item := range v {
			text := strings.TrimSpace(fmt.Sprintf("%v", item))
			if text != "" {
				items = append(items, text)
			}
		}
	case []string:
		for _, item := range v {
			text := strings.TrimSpace(item)
			if text != "" {
				items = append(items, text)
			}
		}
	case string:
		parts := strings.Split(v, ",")
		for _, part := range parts {
			text := strings.TrimSpace(part)
			if text != "" {
				items = append(items, text)
			}
		}
	default:
		return nil
	}

	out := make([]string, 0, len(items))
	for _, item := range items {
		normalized := strings.ReplaceAll(item, "-", ":")
		out = append(out, normalized)
	}
	return out
}

// formatPluginOpts 将 SIP003 字符串参数或 Clash YAML 的 plugin-opts map 统一编码为 sing-box 要求的分号键值串。
func formatPluginOpts(plugin string, val any) string {
	if val == nil {
		return ""
	}
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		if len(v) == 0 {
			return ""
		}
		isObfs := strings.Contains(strings.ToLower(plugin), "obfs")
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			rawVal := v[k]
			if rawVal == nil {
				continue
			}
			key := k
			if isObfs {
				switch strings.ToLower(k) {
				case "mode":
					key = "obfs"
				case "host":
					key = "obfs-host"
				}
			}
			if b, ok := rawVal.(bool); ok {
				if b {
					parts = append(parts, key)
				}
				continue
			}
			valStr := strings.TrimSpace(fmt.Sprintf("%v", rawVal))
			if valStr != "" {
				parts = append(parts, key+"="+valStr)
			}
		}
		return strings.Join(parts, ";")
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

// parseMbps 解析 Clash Meta 带宽配置（如 100、"100 Mbps"、"1 Gbps"）为 sing-box 要求的整数 Mbps。
func parseMbps(val any) int {
	if val == nil {
		return 0
	}
	switch v := val.(type) {
	case int:
		return max(v, 0)
	case int64:
		return max(int(v), 0)
	case float64:
		return max(int(v), 0)
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return 0
		}
		fields := strings.Fields(trimmed)
		numStr := fields[0]
		unit := ""
		if len(fields) > 1 {
			unit = strings.ToLower(fields[1])
		} else {
			// 支持无空格写法（如 "100Mbps" / "1Gbps"）。
			i := 0
			for i < len(numStr) && ((numStr[i] >= '0' && numStr[i] <= '9') || numStr[i] == '.') {
				i++
			}
			unit = strings.ToLower(numStr[i:])
			numStr = numStr[:i]
		}
		parsed, err := strconv.ParseFloat(numStr, 64)
		if err != nil || parsed <= 0 {
			return 0
		}
		if strings.HasPrefix(unit, "g") {
			return int(parsed * 1000)
		}
		return int(parsed)
	default:
		return 0
	}
}
