package mitm

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	// ErrGroupExists 表示已存在同 ID 的 MITM 场景分组。
	ErrGroupExists = errors.New("mitm: group already exists")
	// ErrGroupNotFound 表示目标 MITM 场景分组不存在。
	ErrGroupNotFound = errors.New("mitm: group not found")
)

// Group 描述一个可整体启停的联调场景分组（如“堆糖 App -> wale + t123”），
// 开启时自动从组内已启用的重写/转发规则推导解密域名，并可附加额外域名。
type Group struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Domains      []string `json:"domains,omitempty"`
	DomainSuffix []string `json:"domainSuffix,omitempty"`
}

func normalizeGroup(g Group) Group {
	out := Group{
		ID:           strings.TrimSpace(g.ID),
		Name:         strings.TrimSpace(g.Name),
		Enabled:      g.Enabled,
		Domains:      trimSlice(g.Domains),
		DomainSuffix: trimSlice(g.DomainSuffix),
	}
	if out.Name == "" {
		out.Name = out.ID
	}
	return out
}

// ValidateGroup 校验场景分组 ID 与域名白名单通配符限制。
func ValidateGroup(g Group) error {
	norm := normalizeGroup(g)
	if norm.ID == "" {
		return fmt.Errorf("group id is required: %w", ErrInvalidConfig)
	}
	if norm.ID == "default" {
		return fmt.Errorf("group id %q is reserved: %w", norm.ID, ErrInvalidConfig)
	}
	for _, d := range norm.Domains {
		if isWildcardHost(d) {
			return fmt.Errorf("global wildcard group domain %q is forbidden: %w", d, ErrInvalidConfig)
		}
	}
	for _, d := range norm.DomainSuffix {
		if isWildcardHost(d) {
			return fmt.Errorf("global wildcard group domain_suffix %q is forbidden: %w", d, ErrInvalidConfig)
		}
	}
	return nil
}

// ExtractLiteralHost 从前缀或正则 URL 规则中提取明确的字面量主机名，用于分组开启时自动推导 MITM Scope。
func ExtractLiteralHost(matchMode, pattern string) string {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return ""
	}
	mode := strings.ToLower(strings.TrimSpace(matchMode))
	if mode == "prefix" {
		u, err := url.Parse(trimmed)
		if err != nil {
			return ""
		}
		return cleanLiteralHost(u.Hostname())
	}

	unanchored := strings.TrimPrefix(trimmed, "^")
	for _, pfx := range []string{"https://", "http://", `https\?://`} {
		if !strings.HasPrefix(unanchored, pfx) {
			continue
		}
		rest := strings.TrimPrefix(unanchored, pfx)
		end := strings.IndexAny(rest, "/?#")
		if end >= 0 {
			rest = rest[:end]
		}
		// 仅接受完整的字面量 Host（转义点 `\.` 合法，其余任意正则元字符一律拒绝推导）。
		if strings.ContainsAny(rest, "*?+[](){}^$|") {
			return ""
		}
		// 将 `\.` 还原为 `.` 后若仍含反斜杠则视为非字面量表达式。
		hostPart := strings.ReplaceAll(rest, `\.`, ".")
		if strings.Contains(hostPart, `\`) {
			return ""
		}
		if strings.Contains(hostPart, ":") && !strings.HasPrefix(hostPart, "[") {
			hostPart, _, _ = strings.Cut(hostPart, ":")
		}
		hostPart = strings.Trim(hostPart, "[]")
		return cleanLiteralHost(hostPart)
	}
	return ""
}

func cleanLiteralHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || strings.ContainsAny(h, "*?+[](){}^$|\\") {
		return ""
	}
	return h
}

// CompileRewrite 将 prefix 简写模式的规则编译为运行时可用的 url_regex 与带 $1 的 target。
func CompileRewrite(r RewriteRule) (RewriteRule, error) {
	out := normalizeRewriteRule(r)
	if out.MatchMode != "prefix" {
		return out, nil
	}
	u, err := url.Parse(out.URLRegex)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return RewriteRule{}, fmt.Errorf("rewrite %q prefix url must be a valid http(s) URL with host: %w", out.ID, ErrInvalidConfig)
	}
	// 无路径且无查询的前缀（如 https://api.example.com）增加 authority 边界，防止误匹配 api.example.com.evil。
	if u.Path == "" && u.RawQuery == "" {
		out.URLRegex = "^" + regexp.QuoteMeta(out.URLRegex) + "(/.*|\\?.*|$)"
	} else {
		out.URLRegex = "^" + regexp.QuoteMeta(out.URLRegex) + "(.*)$"
	}
	if (out.Type == "forward" || out.Type == "redirect") && out.Target != "" &&
		!strings.Contains(out.Target, "$1") && !strings.Contains(out.Target, "${1}") {
		out.Target += "$1"
	}
	return out, nil
}

// IsScopeRestricted 判断当前配置是否显式启用了白名单/分组模式；
// 为 true 时即使所有 Scope/分组均被停用，也应拒绝解密而非退回全量抓包。
func IsScopeRestricted(cfg Config) bool {
	return len(cfg.Scopes) > 0 || len(cfg.Groups) > 0
}

// EffectiveScopes 返回手工 Scope、已启用分组自动推导出的 Scope，以及合并后的全量运行时 Scope。
// 仅从显式归属已启用分组的规则推导域名，避免存量未分组规则意外改变原有 Scope 约束。
func EffectiveScopes(cfg Config) (manual []Scope, derived []Scope, all []Scope) {
	manual = append([]Scope{}, cfg.Scopes...)
	groupByID := make(map[string]Group, len(cfg.Groups))
	for _, g := range cfg.Groups {
		groupByID[g.ID] = g
	}

	derivedDomains := make(map[string][]string)
	derivedSuffix := make(map[string][]string)
	groupOrder := make([]string, 0, len(cfg.Groups))
	seenOrder := make(map[string]struct{})
	trackGroup := func(id string) {
		if _, ok := seenOrder[id]; ok {
			return
		}
		seenOrder[id] = struct{}{}
		groupOrder = append(groupOrder, id)
	}

	for _, g := range cfg.Groups {
		if !g.Enabled {
			continue
		}
		trackGroup(g.ID)
		derivedDomains[g.ID] = appendUniqueStrings(derivedDomains[g.ID], g.Domains...)
		derivedSuffix[g.ID] = appendUniqueStrings(derivedSuffix[g.ID], g.DomainSuffix...)
	}

	for _, r := range cfg.Rewrites {
		if !r.Enabled || r.GroupID == "" {
			continue
		}
		g, exists := groupByID[r.GroupID]
		if !exists || !g.Enabled {
			continue
		}
		host := ExtractLiteralHost(r.MatchMode, r.URLRegex)
		if host == "" {
			continue
		}
		trackGroup(g.ID)
		derivedDomains[g.ID] = appendUniqueStrings(derivedDomains[g.ID], host)
	}

	derived = make([]Scope, 0, len(groupOrder))
	for _, id := range groupOrder {
		doms := derivedDomains[id]
		sfxs := derivedSuffix[id]
		if len(doms) == 0 && len(sfxs) == 0 {
			continue
		}
		derived = append(derived, Scope{
			ID:           "group:" + id,
			Domain:       doms,
			DomainSuffix: sfxs,
		})
	}

	all = make([]Scope, 0, len(manual)+len(derived))
	all = append(all, manual...)
	all = append(all, derived...)
	return manual, derived, all
}

// EffectiveRewrites 返回当前应下发至 sing-box 引擎的已启用且所属分组已启用的重写规则（已编译）。
func EffectiveRewrites(cfg Config) []RewriteRule {
	enabledGroups := make(map[string]bool, len(cfg.Groups))
	for _, g := range cfg.Groups {
		enabledGroups[g.ID] = g.Enabled
	}
	out := make([]RewriteRule, 0, len(cfg.Rewrites))
	for _, r := range cfg.Rewrites {
		if !r.Enabled {
			continue
		}
		if r.GroupID != "" && !enabledGroups[r.GroupID] {
			continue
		}
		compiled, err := CompileRewrite(r)
		if err != nil {
			continue
		}
		out = append(out, compiled)
	}
	return out
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, item := range items {
		trimmed := strings.ToLower(strings.TrimSpace(item))
		if trimmed == "" || slices.Contains(dst, trimmed) {
			continue
		}
		dst = append(dst, trimmed)
	}
	return dst
}
