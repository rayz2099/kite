package subscription

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxPayloadBytes 限制单次拉取的订阅响应上限，防止异常大包耗尽内存。
	DefaultMaxPayloadBytes int64 = 10 << 20
	// UserAgentClashMeta 作为 Clash / Auto 订阅拉取的默认 User-Agent，兼容主流机场下发 Clash Meta 节点与流量头。
	UserAgentClashMeta = "clash.meta"
	// UserAgentSingBox 作为 sing-box 原生订阅拉取的 User-Agent，促使机场返回原生 sing-box JSON 配置。
	UserAgentSingBox = "sing-box"
	// DefaultUserAgent 作为未显式指定格式时的默认 HTTP 请求标识。
	DefaultUserAgent = UserAgentClashMeta
	defaultTimeout   = 30 * time.Second
)

// UserAgentForFormat 按订阅格式选择机场兼容的 User-Agent，避免服务端下发不匹配的载荷格式。
func UserAgentForFormat(format Format) string {
	if format == FormatSingBox {
		return UserAgentSingBox
	}
	return UserAgentClashMeta
}

// Fetcher 负责通过 HTTP(S) 安全拉取远程订阅载荷，统一执行状态码与体积约束。
type Fetcher struct {
	client    *http.Client
	maxBytes  int64
	userAgent string
}

// NewFetcher 创建订阅拉取器；未提供自定义客户端时使用带超时的独立默认客户端。
func NewFetcher(client *http.Client) *Fetcher {
	httpClient := client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
	}
	return &Fetcher{
		client:    httpClient,
		maxBytes:  DefaultMaxPayloadBytes,
		userAgent: DefaultUserAgent,
	}
}

// Fetch 从指定 HTTP(S) 地址直连拉取订阅原始内容，显式禁用环境/系统代理，仅接受 200 OK 且在体积上限内的非空响应。
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	return f.FetchWithProxy(ctx, rawURL, "")
}

// FetchWithProxy 从指定 HTTP(S) 地址拉取原始内容；proxyURL 为空时强制直连（Transport.Proxy=nil），非空时显式经由目标代理拉取。
func (f *Fetcher) FetchWithProxy(ctx context.Context, rawURL, proxyURL string) ([]byte, error) {
	opts := FetchOptions{
		URL:      rawURL,
		ProxyURL: proxyURL,
	}
	resp, err := f.FetchWithOptions(ctx, opts)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// FetchWithOptions 按显式代理与 User-Agent 拉取远程订阅，并同步解析 Subscription-Userinfo 流量与到期响应头。
func (f *Fetcher) FetchWithOptions(ctx context.Context, opts FetchOptions) (*FetchResponse, error) {
	trimmed := strings.TrimSpace(opts.URL)
	parsedURL, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse subscription url: %w", ErrInvalidURL)
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	validScheme := scheme == "http" || scheme == "https"
	if !validScheme || parsedURL.Host == "" {
		return nil, fmt.Errorf("validate subscription url %q: %w", opts.URL, ErrInvalidURL)
	}

	httpClient, err := f.clientForProxy(opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build subscription request: %w", err)
	}
	userAgent := cmp.Or(strings.TrimSpace(opts.UserAgent), f.userAgent)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription %s: %w", parsedURL.Host, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{
			Host:       parsedURL.Host,
			StatusCode: resp.StatusCode,
		}
	}

	limit := f.maxBytes + 1
	limitedReader := io.LimitReader(resp.Body, limit)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("read subscription body %s: %w", parsedURL.Host, err)
	}

	if int64(len(body)) > f.maxBytes {
		return nil, fmt.Errorf("read subscription body %s: %w", parsedURL.Host, ErrPayloadTooLarge)
	}

	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) == 0 {
		return nil, fmt.Errorf("read subscription body %s: %w", parsedURL.Host, ErrEmptyPayload)
	}

	userInfo := ParseSubscriptionUserInfo(resp.Header.Get("Subscription-Userinfo"))
	return &FetchResponse{
		Body:     body,
		UserInfo: userInfo,
	}, nil
}

// ParseSubscriptionUserInfo 解析机场响应头 Subscription-Userinfo（如 upload=1; download=2; total=3; expire=4）。
func ParseSubscriptionUserInfo(header string) *UserInfo {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return nil
	}

	var (
		info  UserInfo
		found bool
	)
	for part := range strings.SplitSeq(trimmed, ";") {
		key, rawVal, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		vStr := strings.TrimSpace(rawVal)
		val, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch k {
		case "upload":
			info.Upload = val
			found = true
		case "download":
			info.Download = val
			found = true
		case "total":
			info.Total = val
			found = true
		case "expire":
			info.Expire = val
			found = true
		}
	}
	if !found {
		return nil
	}
	return &info
}

func (f *Fetcher) clientForProxy(proxyURL string) (*http.Client, error) {
	trimmedProxy := strings.TrimSpace(proxyURL)
	var proxyFn func(*http.Request) (*url.URL, error)
	if trimmedProxy != "" {
		parsedProxy, err := parseProxyURL(trimmedProxy)
		if err != nil {
			return nil, err
		}
		proxyFn = http.ProxyURL(parsedProxy)
	}

	// 每次按目标模式克隆底层 Transport，防止 Direct 模式意外继承 HTTP_PROXY/HTTPS_PROXY 环境变量。
	var baseTransport *http.Transport
	switch tr := f.client.Transport.(type) {
	case nil:
		defTr, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			baseTransport = defTr.Clone()
		} else {
			baseTransport = &http.Transport{}
		}
	case *http.Transport:
		baseTransport = tr.Clone()
	default:
		if trimmedProxy == "" {
			return f.client, nil
		}
		return nil, fmt.Errorf("custom transport does not support proxy override: %w", ErrInvalidURL)
	}

	baseTransport.Proxy = proxyFn
	cloned := *f.client
	cloned.Transport = baseTransport
	return &cloned, nil
}

func parseProxyURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url %q: %w", raw, ErrInvalidURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	valid := scheme == "http" || scheme == "https" || scheme == "socks5" || scheme == "socks5h"
	if !valid || parsed.Host == "" {
		return nil, fmt.Errorf("validate proxy url %q: %w", raw, ErrInvalidURL)
	}
	return parsed, nil
}

// IsLocalSource 显式区分本地文件源（file:// URI 或本机文件系统路径）与远程 HTTP(S) 等网络协议地址。
func IsLocalSource(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return false
	}
	if strings.HasPrefix(lower, "file://") {
		return true
	}
	if strings.Contains(trimmed, "://") {
		return false
	}
	return true
}

// NormalizeLocalPath 将 file:// URI 或本地路径（支持展开前导 ~/）规范化为绝对文件路径，拒绝网络协议与远程 file 主机。
func NormalizeLocalPath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("normalize local path: empty path: %w", ErrInvalidLocalPath)
	}

	lower := strings.ToLower(trimmed)
	var candidate string
	switch {
	case strings.HasPrefix(lower, "file://"):
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("parse file uri %q: %w", rawPath, ErrInvalidLocalPath)
		}
		if parsed.Host != "" && !strings.EqualFold(parsed.Host, "localhost") {
			return "", fmt.Errorf("reject remote file uri host %q: %w", parsed.Host, ErrInvalidLocalPath)
		}
		if parsed.Path == "" {
			return "", fmt.Errorf("parse file uri %q: empty path: %w", rawPath, ErrInvalidLocalPath)
		}
		decoded := parsed.Path
		if runtime.GOOS == "windows" && len(decoded) >= 3 && decoded[0] == '/' && decoded[2] == ':' {
			decoded = decoded[1:]
		}
		candidate = filepath.FromSlash(decoded)
	case strings.Contains(trimmed, "://"):
		return "", fmt.Errorf("normalize local path %q: unsupported scheme: %w", rawPath, ErrInvalidLocalPath)
	case trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`):
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home dir: %w", err)
		}
		if trimmed == "~" {
			candidate = homeDir
		} else {
			candidate = filepath.Join(homeDir, trimmed[2:])
		}
	default:
		candidate = trimmed
	}

	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path %q: %w", rawPath, err)
	}
	return filepath.Clean(absPath), nil
}

// ReadLocalFile 读取本地订阅或原生配置文件，严格校验文件存在、为普通文件、非空且不超过 10 MiB。
func ReadLocalFile(rawPath string) ([]byte, error) {
	absPath, err := NormalizeLocalPath(rawPath)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat local subscription %s: %w", absPath, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("validate local subscription %s: not a regular file: %w", absPath, ErrInvalidLocalPath)
	}
	if info.Size() > DefaultMaxPayloadBytes {
		return nil, fmt.Errorf("read local subscription %s: %w", absPath, ErrPayloadTooLarge)
	}

	file, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open local subscription %s: %w", absPath, err)
	}
	defer file.Close()

	limit := DefaultMaxPayloadBytes + 1
	limitedReader := io.LimitReader(file, limit)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("read local subscription %s: %w", absPath, err)
	}
	if int64(len(body)) > DefaultMaxPayloadBytes {
		return nil, fmt.Errorf("read local subscription %s: %w", absPath, ErrPayloadTooLarge)
	}

	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) == 0 {
		return nil, fmt.Errorf("read local subscription %s: %w", absPath, ErrEmptyPayload)
	}
	return body, nil
}
