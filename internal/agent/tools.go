package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/rule"
)

type toolDef struct {
	Name        string
	Description string
	Write       bool
	Destructive bool
	InputSchema map[string]any
	Handler     func(s *MCPServer, ctx context.Context, cfg Config, args json.RawMessage) (any, error)
}

var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
	"x-session-token":     {},
}

var sensitiveCURLHeaderRE = regexp.MustCompile(`(?i)(-H\s+')(authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-session-token):[^']*(')`)

func (s *MCPServer) executeTool(ctx context.Context, name string, args json.RawMessage) toolCallResult {
	def, ok := s.toolIndex[name]
	if !ok {
		return toolErrorResult(fmt.Sprintf("unknown tool: %s", name))
	}

	cfg, err := s.getConfig()
	if err != nil {
		return toolErrorResult(fmt.Sprintf("load agent config: %v", err))
	}
	if def.Write && cfg.ReadOnly {
		return toolErrorResult(fmt.Sprintf("blocked by Kite read-only agent policy (%s); disable read-only mode in Kite Settings -> Agent", name))
	}

	val, err := def.Handler(s, ctx, cfg, args)
	if err != nil {
		return toolErrorResult(err.Error())
	}

	var text string
	switch v := val.(type) {
	case string:
		text = v
	default:
		encoded, encErr := json.MarshalIndent(val, "", "  ")
		if encErr != nil {
			return toolErrorResult(fmt.Sprintf("encode tool result: %v", encErr))
		}
		text = string(encoded)
	}
	return toolCallResult{
		Content: []textContent{{Type: "text", Text: text}},
	}
}

func toolErrorResult(msg string) toolCallResult {
	return toolCallResult{
		Content: []textContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func decodeArgs[T any](raw json.RawMessage) (T, error) {
	var out T
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("invalid arguments: %w", err)
	}
	return out, nil
}

func emptySchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": map[string]any{},
	}
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func applyEntrySafetyPolicy(entry mitm.Entry, cfg Config) mitm.Entry {
	out := entry
	if cfg.RedactHeaders {
		out.RequestHeaders = redactHeaderMap(entry.RequestHeaders)
		out.ResponseHeaders = redactHeaderMap(entry.ResponseHeaders)
		out.ResponseTrailers = redactHeaderMap(entry.ResponseTrailers)
	}

	limit := cfg.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}

	// 内嵌原始二进制切片仅在 HAR/内部处理使用，不直接回传超大 base64；解码后明文与 Hex 按上限裁剪。
	out.RequestBody = nil
	out.ResponseBody = nil
	out.ResponseBodyBase64 = ""
	out.DecodedRequestBody, out.RequestBodyTruncated = truncateTextByBytes(entry.DecodedRequestBody, limit, out.RequestBodyTruncated)
	out.DecodedResponseBody, out.ResponseBodyTruncated = truncateTextByBytes(entry.DecodedResponseBody, limit, out.ResponseBodyTruncated)
	out.RequestBodyHex, _ = truncateTextByBytes(entry.RequestBodyHex, limit, out.RequestBodyTruncated)
	out.ResponseBodyHex, _ = truncateTextByBytes(entry.ResponseBodyHex, limit, out.ResponseBodyTruncated)
	return out
}

func redactHeaderMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return src
	}
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		if _, sensitive := sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(k))]; sensitive {
			out[k] = []string{"[redacted]"}
			continue
		}
		out[k] = slices.Clone(vals)
	}
	return out
}

func redactCURLCommand(cmd string) string {
	return sensitiveCURLHeaderRE.ReplaceAllString(cmd, `$1$2: [redacted]$3`)
}

func truncateTextByBytes(text string, limit int, alreadyTruncated bool) (string, bool) {
	if limit <= 0 || len(text) <= limit {
		return text, alreadyTruncated
	}
	return text[:limit] + fmt.Sprintf("\n...[truncated %d bytes by Kite maxBodyBytes policy]", len(text)-limit), true
}

func buildToolCatalog() []toolDef {
	return []toolDef{
		{
			Name:        "kite_status",
			Description: "Get Kite core runtime state, outbound mode, TUN/SystemProxy switches, listen port, and detected LAN IPs.",
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				return s.backend.Status(ctx)
			},
		},
		{
			Name:        "kite_core_toggle",
			Description: "Start or stop Kite proxy core.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"running": map[string]any{"type": "boolean", "description": "true to start core, false to stop core"},
			}, "running"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Running bool `json:"running"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetCoreRunning(ctx, args.Running)
			},
		},
		{
			Name:        "kite_mode_set",
			Description: "Switch Kite global outbound mode between rule, global, and direct.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"mode": map[string]any{"type": "string", "enum": []string{"rule", "global", "direct"}},
			}, "mode"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Mode string `json:"mode"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetMode(ctx, args.Mode)
			},
		},
		{
			Name:        "kite_allow_lan_set",
			Description: "Enable or disable LAN proxy access (useful when capturing traffic from a phone over Wi-Fi).",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"enabled": map[string]any{"type": "boolean"},
			}, "enabled"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Enabled bool `json:"enabled"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetAllowLAN(ctx, args.Enabled)
			},
		},
		{
			Name:        "kite_activity",
			Description: "Get live proxy throughput rates, cumulative upload/download bytes, and active connection count.",
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				return s.backend.Activity(ctx)
			},
		},
		{
			Name:        "kite_policy_groups",
			Description: "List policy selector groups, active outbounds, candidate nodes, and cached latencies.",
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				return s.backend.PolicyGroups(ctx)
			},
		},
		{
			Name:        "kite_policy_select",
			Description: "Switch the active outbound node inside a policy group.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"group":    map[string]any{"type": "string"},
				"outbound": map[string]any{"type": "string"},
			}, "group", "outbound"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Group    string `json:"group"`
					Outbound string `json:"outbound"`
				}](raw)
				if err != nil {
					return nil, err
				}
				if err := s.backend.SelectOutbound(ctx, args.Group, args.Outbound); err != nil {
					return nil, err
				}
				return map[string]any{"ok": true, "group": args.Group, "outbound": args.Outbound}, nil
			},
		},
		{
			Name:        "kite_policy_test",
			Description: "Run URL latency tests for every outbound in a policy group.",
			InputSchema: objectSchema(map[string]any{
				"group": map[string]any{"type": "string"},
			}, "group"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Group string `json:"group"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.TestGroupLatency(ctx, args.Group)
			},
		},
		{
			Name:        "kite_rule_list",
			Description: "List built-in routing presets and user-defined custom routing rules.",
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				return s.backend.RuleConfig(ctx)
			},
		},
		{
			Name:        "kite_rule_add",
			Description: "Add a custom routing rule (for example force a domain or suffix through Proxy, Direct, or Reject) and reload core if needed.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"id":        map[string]any{"type": "string", "description": "Optional rule ID; auto-generated when omitted"},
				"matchType": map[string]any{"type": "string", "enum": []string{"domain", "domain_suffix", "domain_keyword", "ip_cidr"}},
				"value":     map[string]any{"type": "string"},
				"action":    map[string]any{"type": "string", "enum": []string{"proxy", "direct", "reject"}},
				"enabled":   map[string]any{"type": "boolean", "description": "Defaults to true"},
			}, "matchType", "value", "action"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID        string `json:"id"`
					MatchType string `json:"matchType"`
					Value     string `json:"value"`
					Action    string `json:"action"`
					Enabled   *bool  `json:"enabled"`
				}](raw)
				if err != nil {
					return nil, err
				}
				cfg, err := s.backend.RuleConfig(ctx)
				if err != nil {
					return nil, err
				}
				enabled := true
				if args.Enabled != nil {
					enabled = *args.Enabled
				}
				newRule := rule.CustomRule{
					ID:        strings.TrimSpace(args.ID),
					Enabled:   enabled,
					MatchType: strings.TrimSpace(args.MatchType),
					Value:     strings.TrimSpace(args.Value),
					Action:    strings.TrimSpace(args.Action),
				}
				cfg.CustomRules = append([]rule.CustomRule{newRule}, cfg.CustomRules...)
				return s.backend.UpdateRuleConfig(ctx, cfg)
			},
		},
		{
			Name:        "kite_rule_delete",
			Description: "Delete a custom routing rule by ID.",
			Write:       true,
			Destructive: true,
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				cfg, err := s.backend.RuleConfig(ctx)
				if err != nil {
					return nil, err
				}
				targetID := strings.TrimSpace(args.ID)
				filtered := make([]rule.CustomRule, 0, len(cfg.CustomRules))
				removed := false
				for _, cr := range cfg.CustomRules {
					if cr.ID == targetID {
						removed = true
						continue
					}
					filtered = append(filtered, cr)
				}
				if !removed {
					return nil, fmt.Errorf("custom rule not found: %s", targetID)
				}
				cfg.CustomRules = filtered
				return s.backend.UpdateRuleConfig(ctx, cfg)
			},
		},
		{
			Name:        "kite_route_match",
			Description: "Diagnose how Kite routes and resolves DNS for a target domain or IP address.",
			InputSchema: objectSchema(map[string]any{
				"target":  map[string]any{"type": "string", "description": "Host or IP address"},
				"port":    map[string]any{"type": "integer", "description": "Destination port, defaults to 443"},
				"network": map[string]any{"type": "string", "enum": []string{"tcp", "udp"}, "description": "Defaults to tcp"},
			}, "target"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Target  string `json:"target"`
					Port    uint16 `json:"port"`
					Network string `json:"network"`
				}](raw)
				if err != nil {
					return nil, err
				}
				if args.Port == 0 {
					args.Port = 443
				}
				if strings.TrimSpace(args.Network) == "" {
					args.Network = "tcp"
				}
				return s.backend.MatchRoute(ctx, args.Target, args.Port, args.Network)
			},
		},
		{
			Name:        "kite_mitm_status",
			Description: "Get MITM decryption switch, capture pause state, Root CA trust state, active scopes, rewrite rules, capture count, and mobile onboarding info.",
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				return s.backend.MITMStatus(ctx)
			},
		},
		{
			Name:        "kite_mitm_toggle",
			Description: "Enable or disable HTTPS/HTTP MITM decryption and traffic capture.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"enabled": map[string]any{"type": "boolean"},
			}, "enabled"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Enabled bool `json:"enabled"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetMITMEnabled(ctx, args.Enabled)
			},
		},
		{
			Name:        "kite_mitm_pause",
			Description: "Pause or resume appending new HTTP(S) events into Kite's in-memory capture buffer.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"paused": map[string]any{"type": "boolean"},
			}, "paused"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Paused bool `json:"paused"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetMITMPaused(ctx, args.Paused)
			},
		},
		{
			Name:        "kite_mitm_clear",
			Description: "Clear all in-memory MITM capture entries before starting a clean capture session.",
			Write:       true,
			Destructive: true,
			InputSchema: emptySchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				if err := s.backend.ClearMITMCaptures(ctx); err != nil {
					return nil, err
				}
				return map[string]any{"ok": true}, nil
			},
		},
		{
			Name:        "kite_mitm_captures",
			Description: "List captured HTTP(S)/gRPC request summaries newest-first with optional filters (process, clientIp, domain, search, limit) plus grouped counts.",
			InputSchema: objectSchema(map[string]any{
				"process":  map[string]any{"type": "string"},
				"clientIp": map[string]any{"type": "string"},
				"domain":   map[string]any{"type": "string"},
				"search":   map[string]any{"type": "string"},
				"ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"limit":    map[string]any{"type": "integer", "description": "Defaults to 50"},
			}),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				filter, err := decodeArgs[mitm.CaptureFilter](raw)
				if err != nil {
					return nil, err
				}
				if filter.Limit <= 0 {
					filter.Limit = 50
				}
				return s.backend.ListMITMCaptures(ctx, filter)
			},
		},
		{
			Name:        "kite_mitm_detail",
			Description: "Get full headers, HTTP/2 trailers (e.g. grpc-status), and automatically decompressed/decoded request & response bodies (JSON, text, gRPC/Protobuf wire decode, or Hex) for a captured entry ID. Respects Kite redaction & maxBodyBytes settings.",
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, cfg Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				entry, err := s.backend.GetMITMCaptureDetail(ctx, args.ID)
				if err != nil {
					return nil, err
				}
				return applyEntrySafetyPolicy(entry, cfg), nil
			},
		},
		{
			Name:        "kite_mitm_export_curl",
			Description: "Format a captured entry ID as an executable curl command (respects sensitive header redaction policy).",
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, cfg Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				cmd, err := s.backend.ExportMITMCURL(ctx, args.ID)
				if err != nil {
					return nil, err
				}
				if cfg.RedactHeaders {
					cmd = redactCURLCommand(cmd)
				}
				return cmd, nil
			},
		},
		{
			Name:        "kite_mitm_export_har",
			Description: "Export matching captured entries (supports specific ids or filters) as a HAR 1.2 JSON string.",
			InputSchema: objectSchema(map[string]any{
				"process":  map[string]any{"type": "string"},
				"clientIp": map[string]any{"type": "string"},
				"domain":   map[string]any{"type": "string"},
				"search":   map[string]any{"type": "string"},
				"ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}),
			Handler: func(s *MCPServer, ctx context.Context, cfg Config, raw json.RawMessage) (any, error) {
				filter, err := decodeArgs[mitm.CaptureFilter](raw)
				if err != nil {
					return nil, err
				}
				harText, err := s.backend.ExportMITMHAR(ctx, filter)
				if err != nil {
					return nil, err
				}
				if cfg.RedactHeaders {
					// 若开启脱敏，复用正则清洗导出的 HAR 头部敏感凭证，避免旁路泄露。
					harText = redactHARHeaders(harText)
				}
				limit := cfg.MaxBodyBytes * 4
				if limit > 0 && len(harText) > limit {
					harText, _ = truncateTextByBytes(harText, limit, false)
				}
				return harText, nil
			},
		},
		{
			Name:        "kite_mitm_onboarding",
			Description: "Start or stop Kite's temporary LAN Root CA onboarding HTTP server for installing certificates on a phone.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"start", "stop"}},
			}, "action"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Action string `json:"action"`
				}](raw)
				if err != nil {
					return nil, err
				}
				switch strings.ToLower(strings.TrimSpace(args.Action)) {
				case "start":
					return s.backend.StartMITMOnboarding(ctx)
				case "stop":
					if err := s.backend.StopMITMOnboarding(ctx); err != nil {
						return nil, err
					}
					return map[string]any{"running": false}, nil
				default:
					return nil, fmt.Errorf("invalid onboarding action %q (want start or stop)", args.Action)
				}
			},
		},
		{
			Name:        "kite_mitm_android_status",
			Description: "List connected ADB Android devices along with SDK version, emulator/root capability, HTTP proxy, and Kite system CA status.",
			InputSchema: objectSchema(map[string]any{}),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, _ json.RawMessage) (any, error) {
				devices, err := s.backend.ListAndroidMITMDevices(ctx)
				if err != nil {
					return nil, err
				}
				return map[string]any{"devices": devices}, nil
			},
		},
		{
			Name:        "kite_mitm_android_setup",
			Description: "Configure an ADB-connected Android device to route through Kite (usb reverse or lan proxy) and inject Kite Root CA into the system trust store via tmpfs overlay on emulators/rooted devices.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"serial":    map[string]any{"type": "string"},
				"mode":      map[string]any{"type": "string", "enum": []string{"usb", "lan"}},
				"inject_ca": map[string]any{"type": "boolean"},
			}),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Serial   string `json:"serial"`
					Mode     string `json:"mode"`
					InjectCA *bool  `json:"inject_ca"`
				}](raw)
				if err != nil {
					return nil, err
				}
				injectCA := true
				if args.InjectCA != nil {
					injectCA = *args.InjectCA
				}
				mode := strings.TrimSpace(args.Mode)
				if mode == "" {
					mode = "usb"
				}
				return s.backend.SetupAndroidMITM(ctx, mitm.AndroidSetupOptions{
					Serial:         args.Serial,
					Mode:           mode,
					InjectSystemCA: injectCA,
				})
			},
		},
		{
			Name:        "kite_mitm_android_cleanup",
			Description: "Clear the global HTTP proxy setting and remove any Kite adb reverse port mapping on the target Android device.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"serial": map[string]any{"type": "string"},
			}),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Serial string `json:"serial"`
				}](raw)
				if err != nil {
					return nil, err
				}
				if err := s.backend.CleanupAndroidMITM(ctx, args.Serial); err != nil {
					return nil, err
				}
				return map[string]any{"cleaned": true, "serial": args.Serial}, nil
			},
		},
		{
			Name:        "kite_mitm_android_patch_apk",
			Description: "Repackage an Android APK (pulled by package name or from local apk_path) to trust Kite Root CA via embedded network_security_config.xml, re-sign with Kite debug keystore, and optionally install it back.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"serial":      map[string]any{"type": "string"},
				"package":     map[string]any{"type": "string"},
				"apk_path":    map[string]any{"type": "string"},
				"output_path": map[string]any{"type": "string"},
				"install":     map[string]any{"type": "boolean"},
			}),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Serial     string `json:"serial"`
					Package    string `json:"package"`
					APKPath    string `json:"apk_path"`
					OutputPath string `json:"output_path"`
					Install    bool   `json:"install"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.PatchAndroidMITMAPK(ctx, mitm.AndroidPatchAPKOptions{
					Serial:     args.Serial,
					Package:    args.Package,
					APKPath:    args.APKPath,
					OutputPath: args.OutputPath,
					Install:    args.Install,
				})
			},
		},
		{
			Name:        "kite_mitm_scope_add",
			Description: "Add a MITM capture scope filter (by domain, domain_suffix, process_name, or client_ip/CIDR). Empty scope list captures all decrypted traffic.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"id":            map[string]any{"type": "string"},
				"domain":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"domain_suffix": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"process_name":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"client_ip":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				scope, err := decodeArgs[mitm.Scope](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.AddMITMScope(ctx, scope)
			},
		},
		{
			Name:        "kite_mitm_scope_remove",
			Description: "Remove a MITM capture scope by ID.",
			Write:       true,
			Destructive: true,
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.RemoveMITMScope(ctx, args.ID)
			},
		},
		{
			Name:        "kite_mitm_skip_media_toggle",
			Description: "Enable or disable skipping body buffering for static media responses (image/*, video/*, audio/*, font/*) to keep browsing fast.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"skip": map[string]any{"type": "boolean"},
			}, "skip"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					Skip bool `json:"skip"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.SetMITMSkipMediaBody(ctx, args.Skip)
			},
		},
		{
			Name:        "kite_mitm_group_add",
			Description: "Create a composable MITM dev group (auto-derives decrypt scopes from enabled child rewrite/forward rules).",
			Write:       true,
			InputSchema: groupSchema("id", "name"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				g, err := decodeArgs[mitm.Group](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.AddMITMGroup(ctx, g)
			},
		},
		{
			Name:        "kite_mitm_group_update",
			Description: "Partially update an existing MITM dev group by ID (omitted fields keep their current values).",
			Write:       true,
			InputSchema: groupSchema("id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				patch, err := decodeArgs[struct {
					ID           string    `json:"id"`
					Name         *string   `json:"name"`
					Enabled      *bool     `json:"enabled"`
					Domains      *[]string `json:"domains"`
					DomainSuffix *[]string `json:"domainSuffix"`
				}](raw)
				if err != nil {
					return nil, err
				}
				cur, err := s.backend.MITMStatus(ctx)
				if err != nil {
					return nil, err
				}
				var base mitm.Group
				found := false
				for _, g := range cur.Groups {
					if g.ID == strings.TrimSpace(patch.ID) {
						base = g
						found = true
						break
					}
				}
				if !found {
					return nil, fmt.Errorf("group %q: %w", patch.ID, mitm.ErrGroupNotFound)
				}
				if patch.Name != nil {
					base.Name = *patch.Name
				}
				if patch.Enabled != nil {
					base.Enabled = *patch.Enabled
				}
				if patch.Domains != nil {
					base.Domains = *patch.Domains
				}
				if patch.DomainSuffix != nil {
					base.DomainSuffix = *patch.DomainSuffix
				}
				return s.backend.UpdateMITMGroup(ctx, base)
			},
		},
		{
			Name:        "kite_mitm_group_remove",
			Description: "Remove a MITM dev group by ID (child rules are ungrouped into default).",
			Write:       true,
			Destructive: true,
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.RemoveMITMGroup(ctx, args.ID)
			},
		},
		{
			Name:        "kite_mitm_group_toggle",
			Description: "Enable or disable an entire MITM dev group and its auto-derived decrypt scopes.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"id":      map[string]any{"type": "string"},
				"enabled": map[string]any{"type": "boolean"},
			}, "id", "enabled"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID      string `json:"id"`
					Enabled bool   `json:"enabled"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.ToggleMITMGroup(ctx, args.ID, args.Enabled)
			},
		},
		{
			Name:        "kite_mitm_rewrite_add",
			Description: "Inject a Surge-style HTTP Rewrite or transparent forward (Map Remote) rule into running core.",
			Write:       true,
			InputSchema: rewriteRuleSchema(),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				r, err := decodeArgs[mitm.RewriteRule](raw)
				if err != nil {
					return nil, err
				}
				if strings.EqualFold(r.Type, "forward") && strings.TrimSpace(r.MatchMode) == "" {
					r.MatchMode = "prefix"
				}
				return s.backend.AddMITMRewrite(ctx, r)
			},
		},
		{
			Name:        "kite_mitm_rewrite_update",
			Description: "Update an existing HTTP Rewrite rule by ID.",
			Write:       true,
			InputSchema: rewriteRuleSchema("id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				r, err := decodeArgs[mitm.RewriteRule](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.UpdateMITMRewrite(ctx, r)
			},
		},
		{
			Name:        "kite_mitm_rewrite_remove",
			Description: "Remove an HTTP Rewrite rule by ID.",
			Write:       true,
			Destructive: true,
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID string `json:"id"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.RemoveMITMRewrite(ctx, args.ID)
			},
		},
		{
			Name:        "kite_mitm_rewrite_toggle",
			Description: "Enable or disable an HTTP Rewrite rule by ID.",
			Write:       true,
			InputSchema: objectSchema(map[string]any{
				"id":      map[string]any{"type": "string"},
				"enabled": map[string]any{"type": "boolean"},
			}, "id", "enabled"),
			Handler: func(s *MCPServer, ctx context.Context, _ Config, raw json.RawMessage) (any, error) {
				args, err := decodeArgs[struct {
					ID      string `json:"id"`
					Enabled bool   `json:"enabled"`
				}](raw)
				if err != nil {
					return nil, err
				}
				return s.backend.ToggleMITMRewrite(ctx, args.ID, args.Enabled)
			},
		},
	}
}

func groupSchema(required ...string) map[string]any {
	return objectSchema(map[string]any{
		"id":           map[string]any{"type": "string"},
		"name":         map[string]any{"type": "string"},
		"enabled":      map[string]any{"type": "boolean"},
		"domains":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"domainSuffix": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	}, required...)
}

func rewriteRuleSchema(extraRequired ...string) map[string]any {
	req := append([]string{"name", "type", "urlRegex"}, extraRequired...)
	return objectSchema(map[string]any{
		"id":                 map[string]any{"type": "string"},
		"name":               map[string]any{"type": "string"},
		"groupId":            map[string]any{"type": "string"},
		"matchMode":          map[string]any{"type": "string", "enum": []string{"prefix", "regex"}},
		"enabled":            map[string]any{"type": "boolean"},
		"priority":           map[string]any{"type": "integer"},
		"type":               map[string]any{"type": "string", "enum": []string{"forward", "redirect", "reject", "header", "mock", "body"}},
		"urlRegex":           map[string]any{"type": "string"},
		"methods":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"status":             map[string]any{"type": "integer"},
		"target":             map[string]any{"type": "string"},
		"insecureSkipVerify": map[string]any{"type": "boolean"},
		"mockBody":           map[string]any{"type": "string"},
		"bodyPattern":        map[string]any{"type": "string"},
		"bodyReplacement":    map[string]any{"type": "string"},
		"requestSet":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"requestRemove":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"responseSet":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"responseRemove":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	}, req...)
}

func redactHARHeaders(harText string) string {
	var doc map[string]any
	if err := json.Unmarshal([]byte(harText), &doc); err != nil {
		return harText
	}
	logObj, ok := doc["log"].(map[string]any)
	if !ok {
		return harText
	}
	entries, ok := logObj["entries"].([]any)
	if !ok {
		return harText
	}
	for _, rawEntry := range entries {
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		redactHARNameValueList(entry, "request")
		redactHARNameValueList(entry, "response")
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return harText
	}
	return string(encoded)
}

func redactHARNameValueList(entry map[string]any, section string) {
	sec, ok := entry[section].(map[string]any)
	if !ok {
		return
	}
	headers, ok := sec["headers"].([]any)
	if !ok {
		return
	}
	for _, rawH := range headers {
		h, ok := rawH.(map[string]any)
		if !ok {
			continue
		}
		name, _ := h["name"].(string)
		if _, sensitive := sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(name))]; sensitive {
			h["value"] = "[redacted]"
		}
	}
}

// Keep net/http import referenced cleanly if future HTTP status helpers are added; compile check.
var _ = http.StatusOK
