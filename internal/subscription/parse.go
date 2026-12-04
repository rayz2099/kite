package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Parse 将原始订阅字节解析为标准化的 sing-box 出站列表或原生配置，确保无效输入显式失败。
func Parse(sourceName string, format Format, raw []byte) (*ParseResult, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("parse subscription: %w", ErrEmptyPayload)
	}

	resolvedFormat, err := resolveFormat(format, trimmed)
	if err != nil {
		return nil, err
	}

	switch resolvedFormat {
	case FormatSingBox:
		return parseSingBox(trimmed)
	case FormatClash:
		return parseClashResult(sourceName, trimmed)
	case FormatSSURL:
		return parseSSURLResult(sourceName, trimmed)
	case FormatSSURLB64:
		return parseSSURLB64Result(sourceName, trimmed)
	default:
		return nil, fmt.Errorf("parse subscription format %q: %w", resolvedFormat, ErrUnsupportedFormat)
	}
}

func resolveFormat(format Format, trimmed []byte) (Format, error) {
	if format == "" || format == FormatAuto {
		return detectFormat(trimmed)
	}

	validated, err := ParseFormat(string(format))
	if err != nil {
		return "", err
	}
	if validated == FormatAuto {
		return detectFormat(trimmed)
	}
	return validated, nil
}

func detectFormat(trimmed []byte) (Format, error) {
	if hasSingBoxOutbounds(trimmed) {
		return FormatSingBox, nil
	}

	if hasClashProxies(trimmed) {
		return FormatClash, nil
	}

	text := string(trimmed)
	if hasSupportedURILines(text) {
		return FormatSSURL, nil
	}

	decoded, err := decodeBase64Text(text)
	if err == nil {
		decodedBytes := []byte(decoded)
		if hasClashProxies(decodedBytes) {
			return FormatClash, nil
		}
		if hasSupportedURILines(decoded) {
			return FormatSSURLB64, nil
		}
	}

	return "", fmt.Errorf("detect subscription format: %w", ErrUnsupportedFormat)
}

func hasSingBoxOutbounds(trimmed []byte) bool {
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var doc map[string]any
	err := json.Unmarshal(trimmed, &doc)
	if err != nil {
		return false
	}
	outbounds, ok := doc["outbounds"].([]any)
	return ok && outbounds != nil
}

func parseSingBox(trimmed []byte) (*ParseResult, error) {
	if !hasSingBoxOutbounds(trimmed) {
		return nil, fmt.Errorf("validate sing-box json: missing outbounds array: %w", ErrUnsupportedFormat)
	}
	cloned := bytes.Clone(trimmed)
	return &ParseResult{
		Format:       FormatSingBox,
		NativeConfig: cloned,
	}, nil
}

func hasClashProxies(raw []byte) bool {
	var doc map[string]any
	err := yaml.Unmarshal(raw, &doc)
	if err != nil || doc == nil {
		return false
	}
	proxies, ok := doc["proxies"].([]any)
	return ok && proxies != nil
}

func loadClashDoc(trimmed []byte) (map[string]any, error) {
	var doc map[string]any
	err := yaml.Unmarshal(trimmed, &doc)
	if err == nil && doc != nil {
		if _, ok := doc["proxies"].([]any); ok {
			return doc, nil
		}
	}

	decoded, decErr := decodeBase64Text(string(trimmed))
	if decErr != nil {
		return nil, fmt.Errorf("decode clash yaml: %w", ErrUnsupportedFormat)
	}

	var decodedDoc map[string]any
	yamlErr := yaml.Unmarshal([]byte(decoded), &decodedDoc)
	if yamlErr != nil || decodedDoc == nil {
		return nil, fmt.Errorf("parse decoded clash yaml: %w", ErrUnsupportedFormat)
	}
	if _, ok := decodedDoc["proxies"].([]any); !ok {
		return nil, fmt.Errorf("clash yaml missing proxies list: %w", ErrUnsupportedFormat)
	}
	return decodedDoc, nil
}

func parseClashResult(sourceName string, trimmed []byte) (*ParseResult, error) {
	doc, err := loadClashDoc(trimmed)
	if err != nil {
		return nil, err
	}

	proxies, ok := doc["proxies"].([]any)
	if !ok {
		return nil, fmt.Errorf("clash proxies field invalid: %w", ErrUnsupportedFormat)
	}

	rawNodes := make([]rawNode, 0, len(proxies))
	for _, item := range proxies {
		proxy, ok := item.(map[string]any)
		if !ok {
			continue
		}
		node, ok := parseClashProxy(sourceName, proxy)
		if !ok {
			continue
		}
		rawNodes = append(rawNodes, node)
	}

	return finalizeNodes(FormatClash, rawNodes)
}

func parseClashProxy(sourceName string, proxy map[string]any) (rawNode, bool) {
	kindRaw := stringField(proxy, "type")
	kind := strings.ToLower(strings.TrimSpace(kindRaw))
	name := strings.TrimSpace(stringField(proxy, "name"))
	server := strings.TrimSpace(stringField(proxy, "server"))
	port := intField(proxy, "port")

	if kind == "" || name == "" || server == "" || port <= 0 {
		return rawNode{}, false
	}

	tag := sanitizeTag(sourceName, name)
	return rawNode{
		source: sourceName,
		name:   name,
		tag:    tag,
		kind:   kind,
		server: server,
		port:   port,
		fields: proxy,
	}, true
}

func parseSSURLResult(sourceName string, trimmed []byte) (*ParseResult, error) {
	text := string(trimmed)
	lines := splitNonEmptyLines(text)
	rawNodes := parseURILines(sourceName, lines)
	return finalizeNodes(FormatSSURL, rawNodes)
}

func parseSSURLB64Result(sourceName string, trimmed []byte) (*ParseResult, error) {
	text := string(trimmed)
	decoded, err := decodeBase64Text(text)
	if err != nil {
		return nil, fmt.Errorf("decode base64 subscription: %w", err)
	}
	lines := splitNonEmptyLines(decoded)
	rawNodes := parseURILines(sourceName, lines)
	return finalizeNodes(FormatSSURLB64, rawNodes)
}

func finalizeNodes(format Format, rawNodes []rawNode) (*ParseResult, error) {
	deduped := dedupeNodes(rawNodes)
	outbounds := make([]map[string]any, 0, len(deduped))

	for _, node := range deduped {
		outbound, err := mapNodeToOutbound(node)
		if err != nil {
			continue
		}
		outbounds = append(outbounds, outbound)
	}

	if len(outbounds) == 0 {
		return nil, fmt.Errorf("finalize %s subscription: %w", format, ErrNoValidNodes)
	}

	return &ParseResult{
		Format: format,
		Nodes:  outbounds,
	}, nil
}

func splitNonEmptyLines(text string) []string {
	rawLines := strings.Split(text, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
	}
	return lines
}

func decodeBase64Text(text string) (string, error) {
	fields := strings.Fields(text)
	compact := strings.Join(fields, "")
	if compact == "" {
		return "", ErrEmptyPayload
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(compact)
		if err == nil {
			return string(decoded), nil
		}
	}

	return "", fmt.Errorf("decode base64: %w", ErrUnsupportedFormat)
}

func stringField(m map[string]any, key string) string {
	val, exists := m[key]
	if !exists || val == nil {
		return ""
	}
	switch v := val.(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func intField(m map[string]any, key string) int {
	val, exists := m[key]
	if !exists || val == nil {
		return 0
	}
	switch v := val.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return 0
		}
		return int(parsed)
	case string:
		trimmed := strings.TrimSpace(v)
		parsed, err := strconv.Atoi(trimmed)
		if err != nil {
			return 0
		}
		return parsed
	default:
		return 0
	}
}

func boolField(m map[string]any, key string) bool {
	val, exists := m[key]
	if !exists || val == nil {
		return false
	}
	switch v := val.(type) {
	case bool:
		return v
	case int:
		return v != 0
	case float64:
		return v != 0
	case string:
		lower := strings.ToLower(strings.TrimSpace(v))
		return lower == "true" || lower == "1" || lower == "yes"
	default:
		return false
	}
}
