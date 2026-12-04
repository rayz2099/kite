package subscription

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func hasSupportedURILines(text string) bool {
	lines := splitNonEmptyLines(text)
	for _, line := range lines {
		scheme := extractScheme(line)
		if isSupportedURIScheme(scheme) {
			return true
		}
	}
	return false
}

func isSupportedURIScheme(scheme string) bool {
	switch scheme {
	case "ss", "vmess", "vless", "anytls", "trojan", "hysteria2", "hy2", "tuic":
		return true
	default:
		return false
	}
}

func extractScheme(line string) string {
	idx := strings.Index(line, "://")
	if idx <= 0 {
		return ""
	}
	rawScheme := line[:idx]
	return strings.ToLower(strings.TrimSpace(rawScheme))
}

func parseURILines(sourceName string, lines []string) []rawNode {
	nodes := make([]rawNode, 0, len(lines))
	for i, line := range lines {
		scheme := extractScheme(line)
		var (
			node rawNode
			ok   bool
		)
		switch scheme {
		case "ss":
			node, ok = parseSSURI(sourceName, line, i)
		case "vmess":
			node, ok = parseVMessURI(sourceName, line, i)
		case "vless":
			node, ok = parseVLESSURI(sourceName, line, i)
		case "anytls":
			node, ok = parseAnyTLSURI(sourceName, line, i)
		case "trojan":
			node, ok = parseTrojanURI(sourceName, line, i)
		case "hysteria2", "hy2":
			node, ok = parseHysteria2URI(sourceName, line, i)
		case "tuic":
			node, ok = parseTUICURI(sourceName, line, i)
		default:
			ok = false
		}
		if ok {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

func parseSSURI(sourceName, line string, index int) (rawNode, bool) {
	body := strings.TrimPrefix(line, "ss://")
	body = strings.TrimPrefix(body, "SS://")

	var fragment string
	if before, after, found := strings.Cut(body, "#"); found {
		body = before
		unescaped, err := url.PathUnescape(after)
		if err == nil {
			fragment = unescaped
		} else {
			fragment = after
		}
	}

	var rawQuery string
	if before, after, found := strings.Cut(body, "?"); found {
		body = before
		rawQuery = after
	}

	var (
		userInfo string
		hostPort string
	)
	if idx := strings.LastIndex(body, "@"); idx >= 0 {
		rawUser := body[:idx]
		hostPort = body[idx+1:]
		unescaped, err := url.PathUnescape(rawUser)
		if err == nil {
			userInfo = unescaped
		} else {
			userInfo = rawUser
		}
		if !strings.Contains(userInfo, ":") {
			decoded, decErr := decodeBase64Text(rawUser)
			if decErr != nil {
				return rawNode{}, false
			}
			userInfo = decoded
		}
	} else {
		decoded, decErr := decodeBase64Text(body)
		if decErr != nil {
			return rawNode{}, false
		}
		atIdx := strings.LastIndex(decoded, "@")
		if atIdx < 0 {
			return rawNode{}, false
		}
		userInfo = decoded[:atIdx]
		hostPort = decoded[atIdx+1:]
	}

	method, password, found := strings.Cut(userInfo, ":")
	if !found || method == "" || password == "" {
		return rawNode{}, false
	}

	host, port, err := parseHostPort(hostPort)
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("ss-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(fragment), defaultName)
	fields := map[string]any{
		"type":     "ss",
		"name":     nodeName,
		"server":   host,
		"port":     port,
		"cipher":   method,
		"password": password,
	}

	if rawQuery != "" {
		query, qErr := url.ParseQuery(rawQuery)
		if qErr == nil {
			if pluginVal := queryFirst(query, "plugin"); pluginVal != "" {
				pluginName, pluginOpts, hasOpts := strings.Cut(pluginVal, ";")
				pluginName = strings.TrimSpace(pluginName)
				if pluginName != "" {
					fields["plugin"] = pluginName
					if hasOpts && strings.TrimSpace(pluginOpts) != "" {
						fields["plugin-opts"] = strings.TrimSpace(pluginOpts)
					}
				}
			}
			if queryBool(query, "udp") {
				fields["udp"] = true
			}
		}
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "ss",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseVMessURI(sourceName, line string, index int) (rawNode, bool) {
	idx := strings.Index(line, "://")
	if idx < 0 {
		return rawNode{}, false
	}
	body := line[idx+3:]
	body, _, _ = strings.Cut(body, "#")
	body, _, _ = strings.Cut(body, "?")

	decoded, err := decodeBase64Text(body)
	if err != nil {
		return rawNode{}, false
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(decoded), &obj); err != nil || obj == nil {
		return rawNode{}, false
	}

	host := strings.TrimSpace(stringField(obj, "add"))
	port := intField(obj, "port")
	uuid := strings.TrimSpace(stringField(obj, "id"))
	if host == "" || port <= 0 || uuid == "" {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("vmess-%d", index+1)
	rawPS := strings.TrimSpace(stringField(obj, "ps"))
	nodeName := cmp.Or(rawPS, defaultName)
	alterID := intField(obj, "aid")
	network := strings.ToLower(strings.TrimSpace(stringField(obj, "net")))
	tlsMode := strings.ToLower(strings.TrimSpace(stringField(obj, "tls")))
	security := cmp.Or(strings.TrimSpace(stringField(obj, "scy")), "auto")

	fields := map[string]any{
		"type":    "vmess",
		"name":    nodeName,
		"server":  host,
		"port":    port,
		"uuid":    uuid,
		"alterId": alterID,
		"cipher":  security,
	}

	if network != "" && network != "tcp" {
		fields["network"] = network
	}
	if tlsMode != "" && tlsMode != "none" {
		fields["tls"] = true
	}
	if sni := strings.TrimSpace(stringField(obj, "sni")); sni != "" {
		fields["sni"] = sni
	}
	if hostHeader := strings.TrimSpace(stringField(obj, "host")); hostHeader != "" {
		fields["host"] = hostHeader
	}
	if path := strings.TrimSpace(stringField(obj, "path")); path != "" {
		fields["path"] = path
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "vmess",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseVLESSURI(sourceName, line string, index int) (rawNode, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return rawNode{}, false
	}

	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	uuid := parsed.User.Username()
	if uuid == "" {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("vless-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(parsed.Fragment), defaultName)
	query := parsed.Query()

	network := cmp.Or(queryFirst(query, "type"), "tcp")
	securityRaw := cmp.Or(queryFirst(query, "security"), "none")
	security := strings.ToLower(securityRaw)
	encryption := cmp.Or(queryFirst(query, "encryption"), "none")
	insecure := queryBool(query, "allowInsecure") || queryBool(query, "insecure")

	fields := map[string]any{
		"type":         "vless",
		"name":         nodeName,
		"server":       host,
		"port":         port,
		"uuid":         uuid,
		"encryption":   encryption,
		"flow":         queryFirst(query, "flow"),
		"network":      network,
		"security":     security,
		"sni":          queryFirst(query, "sni"),
		"fingerprint":  queryFirst(query, "fp"),
		"public_key":   queryFirst(query, "pbk"),
		"short_id":     queryFirst(query, "sid"),
		"insecure":     insecure,
		"path":         queryFirst(query, "path"),
		"host":         queryFirst(query, "host"),
		"service_name": queryFirst(query, "serviceName"),
		"alpn":         queryFirst(query, "alpn"),
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "vless",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseAnyTLSURI(sourceName, line string, index int) (rawNode, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return rawNode{}, false
	}

	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	password := parsed.User.Username()
	if password == "" {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("anytls-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(parsed.Fragment), defaultName)
	query := parsed.Query()

	fields := map[string]any{
		"type":        "anytls",
		"name":        nodeName,
		"server":      host,
		"port":        port,
		"password":    password,
		"sni":         queryFirst(query, "sni"),
		"insecure":    queryBool(query, "insecure") || queryBool(query, "allowInsecure"),
		"fingerprint": queryFirst(query, "fp"),
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "anytls",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseTrojanURI(sourceName, line string, index int) (rawNode, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return rawNode{}, false
	}

	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	password := parsed.User.Username()
	if password == "" {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("trojan-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(parsed.Fragment), defaultName)
	query := parsed.Query()
	insecure := queryBool(query, "allowInsecure") || queryBool(query, "insecure")

	fields := map[string]any{
		"type":         "trojan",
		"name":         nodeName,
		"server":       host,
		"port":         port,
		"password":     password,
		"sni":          queryFirst(query, "sni"),
		"insecure":     insecure,
		"alpn":         queryFirst(query, "alpn"),
		"fingerprint":  queryFirst(query, "fp"),
		"network":      queryFirst(query, "type"),
		"path":         queryFirst(query, "path"),
		"host":         queryFirst(query, "host"),
		"service_name": queryFirst(query, "serviceName"),
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "trojan",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseHysteria2URI(sourceName, line string, index int) (rawNode, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return rawNode{}, false
	}

	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	password := parsed.User.Username()
	if password == "" {
		return rawNode{}, false
	}

	defaultName := fmt.Sprintf("hysteria2-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(parsed.Fragment), defaultName)
	query := parsed.Query()
	insecure := queryBool(query, "insecure") || queryBool(query, "allowInsecure")
	ports := cmp.Or(queryFirst(query, "mport"), queryFirst(query, "ports"))

	fields := map[string]any{
		"type":          "hysteria2",
		"name":          nodeName,
		"server":        host,
		"port":          port,
		"password":      password,
		"sni":           queryFirst(query, "sni"),
		"insecure":      insecure,
		"alpn":          queryFirst(query, "alpn"),
		"ports":         ports,
		"obfs":          queryFirst(query, "obfs"),
		"obfs-password": queryFirst(query, "obfs-password"),
		"up":            cmp.Or(queryFirst(query, "upmbps"), queryFirst(query, "up")),
		"down":          cmp.Or(queryFirst(query, "downmbps"), queryFirst(query, "down")),
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "hysteria2",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseTUICURI(sourceName, line string, index int) (rawNode, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return rawNode{}, false
	}

	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || host == "" || port <= 0 {
		return rawNode{}, false
	}

	uuid := strings.TrimSpace(parsed.User.Username())
	if uuid == "" {
		return rawNode{}, false
	}
	password, _ := parsed.User.Password()

	defaultName := fmt.Sprintf("tuic-%d", index+1)
	nodeName := cmp.Or(strings.TrimSpace(parsed.Fragment), defaultName)
	query := parsed.Query()
	insecure := queryBool(query, "allow_insecure") || queryBool(query, "allowInsecure") || queryBool(query, "insecure")

	fields := map[string]any{
		"type":               "tuic",
		"name":               nodeName,
		"server":             host,
		"port":               port,
		"uuid":               uuid,
		"password":           password,
		"congestion_control": cmp.Or(queryFirst(query, "congestion_control"), queryFirst(query, "congestion-control")),
		"udp_relay_mode":     cmp.Or(queryFirst(query, "udp_relay_mode"), queryFirst(query, "udp-relay-mode")),
		"sni":                queryFirst(query, "sni"),
		"alpn":               queryFirst(query, "alpn"),
		"insecure":           insecure,
		"zero_rtt_handshake": queryBool(query, "zero_rtt_handshake") || queryBool(query, "reduce_rtt") || queryBool(query, "reduce-rtt"),
	}

	tag := sanitizeTag(sourceName, nodeName)
	return rawNode{
		source: sourceName,
		name:   nodeName,
		tag:    tag,
		kind:   "tuic",
		server: host,
		port:   port,
		fields: fields,
	}, true
}

func parseHostPort(hostPort string) (string, int, error) {
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", 0, fmt.Errorf("split host port %q: %w", hostPort, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portText)
	}
	return host, port, nil
}

func queryFirst(query url.Values, key string) string {
	raw := query.Get(key)
	return strings.TrimSpace(raw)
}

func queryBool(query url.Values, key string) bool {
	val := strings.ToLower(queryFirst(query, key))
	return val == "1" || val == "true" || val == "yes"
}
