package subscription

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultMaxPayloadBytes 限制单次拉取的订阅响应上限，防止异常大包耗尽内存。
	DefaultMaxPayloadBytes int64 = 10 << 20
	// DefaultUserAgent 作为默认 HTTP 请求标识，兼容常见订阅分发端点的策略校验。
	DefaultUserAgent = "Kite/0.1"
	defaultTimeout   = 30 * time.Second
)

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
	trimmed := strings.TrimSpace(rawURL)
	parsedURL, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse subscription url: %w", ErrInvalidURL)
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	validScheme := scheme == "http" || scheme == "https"
	if !validScheme || parsedURL.Host == "" {
		return nil, fmt.Errorf("validate subscription url %q: %w", rawURL, ErrInvalidURL)
	}

	httpClient, err := f.clientForProxy(proxyURL)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build subscription request: %w", err)
	}
	req.Header.Set("User-Agent", f.userAgent)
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

	return body, nil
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
