package mitm

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// RewriteRule 描述一条 Surge 风格的 HTTP/HTTPS 请求/响应重写或透明转发规则，持久化在 mitm.json 并下发至 sing-box MITM Filter 链。
type RewriteRule struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	GroupID            string            `json:"groupId,omitempty"`
	MatchMode          string            `json:"matchMode,omitempty"` // prefix | regex (默认空等同 regex 兼容存量)
	Enabled            bool              `json:"enabled"`
	Type               string            `json:"type"` // forward | redirect | reject | header | mock | body
	URLRegex           string            `json:"urlRegex"`
	Methods            []string          `json:"methods,omitempty"`
	Priority           int               `json:"priority,omitempty"`
	Status             int               `json:"status,omitempty"`
	Target             string            `json:"target,omitempty"`
	InsecureSkipVerify bool              `json:"insecureSkipVerify,omitempty"`
	RequestSet         map[string]string `json:"requestSet,omitempty"`
	RequestRemove      []string          `json:"requestRemove,omitempty"`
	ResponseSet        map[string]string `json:"responseSet,omitempty"`
	ResponseRemove     []string          `json:"responseRemove,omitempty"`
	BodyPattern        string            `json:"bodyPattern,omitempty"`
	BodyReplacement    string            `json:"bodyReplacement,omitempty"`
	MockBody           string            `json:"mockBody,omitempty"`
}

func normalizeRewriteRule(r RewriteRule) RewriteRule {
	out := r
	out.ID = strings.TrimSpace(out.ID)
	out.Name = strings.TrimSpace(out.Name)
	out.GroupID = strings.TrimSpace(out.GroupID)
	out.MatchMode = strings.ToLower(strings.TrimSpace(out.MatchMode))
	out.Type = strings.ToLower(strings.TrimSpace(out.Type))
	out.URLRegex = strings.TrimSpace(out.URLRegex)
	out.Target = strings.TrimSpace(out.Target)
	out.BodyPattern = strings.TrimSpace(out.BodyPattern)
	if out.Name == "" {
		out.Name = out.ID
	}
	if len(out.Methods) > 0 {
		methods := make([]string, 0, len(out.Methods))
		for _, m := range out.Methods {
			if upper := strings.ToUpper(strings.TrimSpace(m)); upper != "" {
				methods = append(methods, upper)
			}
		}
		out.Methods = methods
	}
	if len(out.RequestRemove) > 0 {
		out.RequestRemove = trimSlice(out.RequestRemove)
	}
	if len(out.ResponseRemove) > 0 {
		out.ResponseRemove = trimSlice(out.ResponseRemove)
	}
	return out
}

// ValidateRewriteRule 严格校验重写规则 ID、类型、URL 正则与各类动作必需参数，禁止空匹配或非法正则。
func ValidateRewriteRule(r RewriteRule) error {
	norm := normalizeRewriteRule(r)
	if norm.ID == "" {
		return fmt.Errorf("rewrite id is required: %w", ErrInvalidConfig)
	}
	if norm.MatchMode != "" && norm.MatchMode != "prefix" && norm.MatchMode != "regex" {
		return fmt.Errorf("rewrite %q invalid match_mode %q: %w", norm.ID, norm.MatchMode, ErrInvalidConfig)
	}
	if norm.URLRegex == "" {
		return fmt.Errorf("rewrite %q url_regex is required: %w", norm.ID, ErrInvalidConfig)
	}
	if norm.MatchMode == "prefix" {
		u, err := url.Parse(norm.URLRegex)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("prefix rewrite %q url must be a valid http(s) URL with host: %w", norm.ID, ErrInvalidConfig)
		}
	} else {
		if _, err := regexp.Compile(norm.URLRegex); err != nil {
			return fmt.Errorf("invalid url_regex %q: %w", norm.URLRegex, ErrInvalidConfig)
		}
	}

	switch norm.Type {
	case "forward":
		u, err := url.Parse(norm.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("forward rule %q target must be a valid http(s) URL with host: %w", norm.ID, ErrInvalidConfig)
		}
	case "redirect":
		if norm.Target == "" {
			return fmt.Errorf("redirect rule %q requires target: %w", norm.ID, ErrInvalidConfig)
		}
		if norm.Status != 0 &&
			norm.Status != http.StatusFound &&
			norm.Status != http.StatusTemporaryRedirect &&
			norm.Status != http.StatusMovedPermanently {
			return fmt.Errorf("redirect status must be 301/302/307, got %d: %w", norm.Status, ErrInvalidConfig)
		}
	case "reject", "block":
		if norm.Status != 0 && (norm.Status < 400 || norm.Status > 599) {
			return fmt.Errorf("reject status must be 4xx/5xx, got %d: %w", norm.Status, ErrInvalidConfig)
		}
	case "header":
		if len(norm.RequestSet) == 0 &&
			len(norm.RequestRemove) == 0 &&
			len(norm.ResponseSet) == 0 &&
			len(norm.ResponseRemove) == 0 {
			return fmt.Errorf("header rule %q requires at least one header modification: %w", norm.ID, ErrInvalidConfig)
		}
	case "mock":
		if norm.Status != 0 && (norm.Status < 100 || norm.Status > 599) {
			return fmt.Errorf("mock status %d is invalid: %w", norm.Status, ErrInvalidConfig)
		}
	case "body":
		if norm.BodyPattern == "" {
			return fmt.Errorf("body rule %q requires body_pattern: %w", norm.ID, ErrInvalidConfig)
		}
		if _, err := regexp.Compile(norm.BodyPattern); err != nil {
			return fmt.Errorf("invalid body_pattern %q: %w", norm.BodyPattern, ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("unsupported rewrite type %q: %w", norm.Type, ErrInvalidConfig)
	}
	return nil
}
