package ipc

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	baseURL = "http://kite-helper"
	// defaultClientTimeout 预留充足时间以容纳 Core 冷启动下载远端 rule_set 的耗时。
	defaultClientTimeout = 90 * time.Second
)

// Client 为 GUI 进程提供强类型的本地 IPC 调用入口，屏蔽底层传输协议与 JSON 编解码细节。
type Client struct {
	addr       string
	transport  *http.Transport
	httpClient *http.Client
}

// NewClient 构造连接到指定本地端点的 IPC 客户端；未传入 addr 时默认使用平台标准端点。
func NewClient(addr string) *Client {
	resolvedAddr := cmp.Or(addr, DefaultEndpoint)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialContext(ctx, resolvedAddr)
		},
	}

	return &Client{
		addr:      resolvedAddr,
		transport: tr,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   defaultClientTimeout,
		},
	}
}

// CloseIdleConnections 释放客户端连接池中的空闲连接，避免进程退出或测试结束时残留句柄。
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

// Ping 通过健康检查端点探测 Helper 是否存活可达。
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Health(ctx)
	return err
}

// Health 查询 Helper 进程版本、PID 与提权状态。
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var resp HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, PathHealth, nil, &resp); err != nil {
		return HealthResponse{}, fmt.Errorf("ipc health: %w", err)
	}
	return resp, nil
}

// Status 查询 Core 当前运行态与生效 Profile 摘要。
func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	var resp StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, PathStatus, nil, &resp); err != nil {
		return StatusResponse{}, fmt.Errorf("ipc status: %w", err)
	}
	return resp, nil
}

// StartCore 请求 Helper 以指定 Profile 配置启动 Core。
func (c *Client) StartCore(ctx context.Context, req StartRequest) error {
	if err := c.doJSON(ctx, http.MethodPost, PathCoreStart, req, nil); err != nil {
		return fmt.Errorf("ipc start core: %w", err)
	}
	return nil
}

// StopCore 请求 Helper 停止当前运行中的 Core。
func (c *Client) StopCore(ctx context.Context) error {
	if err := c.doJSON(ctx, http.MethodPost, PathCoreStop, nil, nil); err != nil {
		return fmt.Errorf("ipc stop core: %w", err)
	}
	return nil
}

// ReloadCore 请求 Helper 以新配置原子重载 Core。
func (c *Client) ReloadCore(ctx context.Context, req StartRequest) error {
	if err := c.doJSON(ctx, http.MethodPost, PathCoreReload, req, nil); err != nil {
		return fmt.Errorf("ipc reload core: %w", err)
	}
	return nil
}

// ValidateCore 请求 Helper 校验 Draft 配置是否可被 Core 正常解析。
func (c *Client) ValidateCore(ctx context.Context, req ValidateRequest) error {
	if err := c.doJSON(ctx, http.MethodPost, PathCoreValidate, req, nil); err != nil {
		return fmt.Errorf("ipc validate core: %w", err)
	}
	return nil
}

// SetMode 请求 Helper 切换全局 Outbound Mode。
func (c *Client) SetMode(ctx context.Context, req ModeRequest) error {
	if err := c.doJSON(ctx, http.MethodPut, PathMode, req, nil); err != nil {
		return fmt.Errorf("ipc set mode: %w", err)
	}
	return nil
}

// Policies 查询所有 Policy Group 及其当前选中 Outbound 与延迟信息。
func (c *Client) Policies(ctx context.Context) ([]PolicyGroup, error) {
	var groups []PolicyGroup
	if err := c.doJSON(ctx, http.MethodGet, PathPolicies, nil, &groups); err != nil {
		return nil, fmt.Errorf("ipc policies: %w", err)
	}
	return groups, nil
}

// SelectOutbound 请求 Helper 将指定 Policy Group 切换到目标 Outbound。
func (c *Client) SelectOutbound(ctx context.Context, req SelectRequest) error {
	if err := c.doJSON(ctx, http.MethodPut, PathPoliciesSelect, req, nil); err != nil {
		return fmt.Errorf("ipc select outbound: %w", err)
	}
	return nil
}

// URLTest 请求 Helper 对指定 Policy Group 或 Outbound 执行延迟测速。
func (c *Client) URLTest(ctx context.Context, req URLTestRequest) (URLTestResponse, error) {
	var resp URLTestResponse
	if err := c.doJSON(ctx, http.MethodPost, PathPoliciesTest, req, &resp); err != nil {
		return URLTestResponse{}, fmt.Errorf("ipc url test: %w", err)
	}
	return resp, nil
}

// Activity 查询 Helper 当前 Core 的实时流量速率、活跃连接与聚合统计快照。
func (c *Client) Activity(ctx context.Context) (ActivityResponse, error) {
	var resp ActivityResponse
	if err := c.doJSON(ctx, http.MethodGet, PathActivity, nil, &resp); err != nil {
		return ActivityResponse{}, fmt.Errorf("ipc activity: %w", err)
	}
	return resp, nil
}

// MatchRoute 请求 Helper 对目标地址执行实时路由规则匹配与 DNS 解析诊断。
func (c *Client) MatchRoute(ctx context.Context, req RouteMatchRequest) (RouteMatchResponse, error) {
	var resp RouteMatchResponse
	if err := c.doJSON(ctx, http.MethodPost, PathRouteMatch, req, &resp); err != nil {
		return RouteMatchResponse{}, fmt.Errorf("ipc match route: %w", err)
	}
	return resp, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	targetURL := baseURL + path
	httpReq, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if reqBody != nil {
		httpReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	}

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer func() {
		_ = httpResp.Body.Close()
	}()

	if httpResp.StatusCode < http.StatusOK || httpResp.StatusCode >= http.StatusMultipleChoices {
		return parseAPIError(httpResp)
	}

	if respBody == nil || httpResp.StatusCode == http.StatusNoContent {
		return nil
	}

	dec := json.NewDecoder(httpResp.Body)
	if err := dec.Decode(respBody); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func parseAPIError(resp *http.Response) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    http.StatusText(resp.StatusCode),
		}
	}

	var errPayload errorResponse
	if jsonErr := json.Unmarshal(raw, &errPayload); jsonErr == nil && errPayload.Error != "" {
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    errPayload.Error,
		}
	}

	msg := strings.TrimSpace(string(raw))
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}
