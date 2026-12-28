package ipc

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/rayz2099/kite/internal/mitm"
)

const (
	// PathMITMStatus 为查询 MITM 解密开关、抓包暂停态与生效 Scope 列表的端点。
	PathMITMStatus = "/v1/mitm/status"
	// PathMITMEnabled 为实时开启或关闭 MITM HTTPS 解密的端点。
	PathMITMEnabled = "/v1/mitm/enabled"
	// PathMITMPaused 为暂停或恢复抓包缓冲区记录的端点。
	PathMITMPaused = "/v1/mitm/paused"
	// PathMITMScopes 为热增删 MITM 抓包范围的端点。
	PathMITMScopes = "/v1/mitm/scopes"
	// PathMITMCaptures 为筛选查询与清空抓包列表的端点。
	PathMITMCaptures = "/v1/mitm/captures"
	// PathMITMCaptureDetail 为按 ID 获取单条完整抓包详情的端点。
	PathMITMCaptureDetail = "/v1/mitm/captures/detail"
	// PathMITMExport 为按筛选条件导出完整抓包条目的端点。
	PathMITMExport = "/v1/mitm/captures/export"
	// PathMITMRewrites 为热增改删 HTTP 重写规则的端点。
	PathMITMRewrites = "/v1/mitm/rewrites"
	// PathMITMState 为原子同步生效 Scopes、编译后 Rewrites 与媒体 Body 跳过策略的端点。
	PathMITMState = "/v1/mitm/state"
)

// MITMSyncStateRequest 携带需要整体替换到运行中 MITM 引擎的生效状态。
type MITMSyncStateRequest struct {
	Scopes          []mitm.Scope       `json:"scopes"`
	Rewrites        []mitm.RewriteRule `json:"rewrites"`
	SkipMediaBody   bool               `json:"skip_media_body"`
	ScopeRestricted bool               `json:"scope_restricted"`
}

// MITMStatusResponse 描述运行中 Core MITM 引擎的当前状态与缓冲计数。
type MITMStatusResponse struct {
	Enabled      bool         `json:"enabled"`
	Paused       bool         `json:"paused"`
	Scopes       []mitm.Scope `json:"scopes"`
	CaptureCount int          `json:"capture_count"`
}

// MITMToggleRequest 携带布尔切换开关值。
type MITMToggleRequest struct {
	Enabled bool `json:"enabled"`
}

// MITMRemoveScopeRequest 指定待移除的抓包 Scope ID。
type MITMRemoveScopeRequest struct {
	ID string `json:"id"`
}

// MITMCaptureDetailRequest 指定待查看详情的抓包条目 ID。
type MITMCaptureDetailRequest struct {
	ID string `json:"id"`
}

// MITMRemoveRewriteRequest 指定待卸载的 HTTP 重写规则 ID。
type MITMRemoveRewriteRequest struct {
	ID string `json:"id"`
}

// MITMStatus 查询 Helper 中运行态 MITM 引擎的启用状态、暂停态与生效范围列表。
func (c *Client) MITMStatus(ctx context.Context) (MITMStatusResponse, error) {
	var resp MITMStatusResponse
	if err := c.doJSON(ctx, http.MethodGet, PathMITMStatus, nil, &resp); err != nil {
		return MITMStatusResponse{}, fmt.Errorf("ipc mitm status: %w", err)
	}
	return resp, nil
}

// SetMITMEnabled 请求 Helper 热切换运行中 Core 的 HTTPS 解密开关。
func (c *Client) SetMITMEnabled(ctx context.Context, req MITMToggleRequest) error {
	if err := c.doJSON(ctx, http.MethodPut, PathMITMEnabled, req, nil); err != nil {
		return fmt.Errorf("ipc set mitm enabled: %w", err)
	}
	return nil
}

// SetMITMPaused 请求 Helper 暂停或恢复写入新的抓包条目。
func (c *Client) SetMITMPaused(ctx context.Context, req MITMToggleRequest) error {
	if err := c.doJSON(ctx, http.MethodPut, PathMITMPaused, req, nil); err != nil {
		return fmt.Errorf("ipc set mitm paused: %w", err)
	}
	return nil
}

// AddMITMScope 请求 Helper 向运行中 Core 热添加一条抓包范围。
func (c *Client) AddMITMScope(ctx context.Context, scope mitm.Scope) error {
	if err := c.doJSON(ctx, http.MethodPost, PathMITMScopes, scope, nil); err != nil {
		return fmt.Errorf("ipc add mitm scope: %w", err)
	}
	return nil
}

// RemoveMITMScope 请求 Helper 从运行中 Core 热移除指定 ID 的抓包范围。
func (c *Client) RemoveMITMScope(ctx context.Context, req MITMRemoveScopeRequest) error {
	if err := c.doJSON(ctx, http.MethodDelete, PathMITMScopes, req, nil); err != nil {
		return fmt.Errorf("ipc remove mitm scope: %w", err)
	}
	return nil
}

// UpsertMITMRewrite 请求 Helper 向运行中 Core 热安装或更新一条 HTTP 重写规则。
func (c *Client) UpsertMITMRewrite(ctx context.Context, rule mitm.RewriteRule) error {
	if err := c.doJSON(ctx, http.MethodPost, PathMITMRewrites, rule, nil); err != nil {
		return fmt.Errorf("ipc upsert mitm rewrite: %w", err)
	}
	return nil
}

// RemoveMITMRewrite 请求 Helper 从运行中 Core 热卸载指定 ID 的 HTTP 重写规则。
func (c *Client) RemoveMITMRewrite(ctx context.Context, req MITMRemoveRewriteRequest) error {
	if err := c.doJSON(ctx, http.MethodDelete, PathMITMRewrites, req, nil); err != nil {
		return fmt.Errorf("ipc remove mitm rewrite: %w", err)
	}
	return nil
}

// SyncMITMState 请求 Helper 原子同步运行中 Core 的 MITM 生效范围、重写规则与媒体 Body 跳过策略。
func (c *Client) SyncMITMState(ctx context.Context, req MITMSyncStateRequest) error {
	if err := c.doJSON(ctx, http.MethodPut, PathMITMState, req, nil); err != nil {
		return fmt.Errorf("ipc sync mitm state: %w", err)
	}
	return nil
}

// MITMCaptures 按进程、客户端 IP、域名与关键词筛选查询内存抓包摘要列表。
func (c *Client) MITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	var resp mitm.CaptureListResult
	if err := c.doJSON(ctx, http.MethodPost, PathMITMCaptures, filter, &resp); err != nil {
		return mitm.CaptureListResult{}, fmt.Errorf("ipc mitm captures: %w", err)
	}
	return resp, nil
}

// ClearMITMCaptures 请求 Helper 清空内存中的抓包缓冲区。
func (c *Client) ClearMITMCaptures(ctx context.Context) error {
	if err := c.doJSON(ctx, http.MethodDelete, PathMITMCaptures, nil, nil); err != nil {
		return fmt.Errorf("ipc clear mitm captures: %w", err)
	}
	return nil
}

// MITMCaptureDetail 按 ID 获取包含解压明文请求/响应头的完整抓包详情。
func (c *Client) MITMCaptureDetail(ctx context.Context, req MITMCaptureDetailRequest) (mitm.Entry, error) {
	var resp mitm.Entry
	if err := c.doJSON(ctx, http.MethodPost, PathMITMCaptureDetail, req, &resp); err != nil {
		return mitm.Entry{}, fmt.Errorf("ipc mitm capture detail: %w", err)
	}
	return resp, nil
}

// MITMExportEntries 按筛选条件拉取完整的解码后抓包条目集合，供 HAR 导出使用。
func (c *Client) MITMExportEntries(ctx context.Context, filter mitm.CaptureFilter) ([]mitm.Entry, error) {
	var resp []mitm.Entry
	if err := c.doJSON(ctx, http.MethodPost, PathMITMExport, filter, &resp); err != nil {
		return nil, fmt.Errorf("ipc mitm export: %w", err)
	}
	return resp, nil
}

func (s *Server) registerMITMRoutes() {
	s.mux.HandleFunc("GET "+PathMITMStatus, s.handleMITMStatus)
	s.mux.HandleFunc("PUT "+PathMITMEnabled, s.handleSetMITMEnabled)
	s.mux.HandleFunc("PUT "+PathMITMPaused, s.handleSetMITMPaused)
	s.mux.HandleFunc("POST "+PathMITMScopes, s.handleAddMITMScope)
	s.mux.HandleFunc("DELETE "+PathMITMScopes, s.handleRemoveMITMScope)
	s.mux.HandleFunc("POST "+PathMITMCaptures, s.handleMITMCaptures)
	s.mux.HandleFunc("DELETE "+PathMITMCaptures, s.handleClearMITMCaptures)
	s.mux.HandleFunc("POST "+PathMITMCaptureDetail, s.handleMITMCaptureDetail)
	s.mux.HandleFunc("POST "+PathMITMExport, s.handleMITMExportEntries)
	s.mux.HandleFunc("POST "+PathMITMRewrites, s.handleUpsertMITMRewrite)
	s.mux.HandleFunc("DELETE "+PathMITMRewrites, s.handleRemoveMITMRewrite)
	s.mux.HandleFunc("PUT "+PathMITMState, s.handleSyncMITMState)
}

func (s *Server) handleMITMStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp, err := s.handler.MITMStatus(ctx)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if resp.Scopes == nil {
		resp.Scopes = []mitm.Scope{}
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetMITMEnabled(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMToggleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.SetMITMEnabled(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetMITMPaused(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMToggleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.SetMITMPaused(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAddMITMScope(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var scope mitm.Scope
	if err := decodeJSON(w, r, &scope); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.AddMITMScope(ctx, scope); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoveMITMScope(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMRemoveScopeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		s.writeError(ctx, w, fmt.Errorf("%w: scope id is required", ErrInvalidRequest))
		return
	}
	if err := s.handler.RemoveMITMScope(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMITMCaptures(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var filter mitm.CaptureFilter
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &filter); err != nil {
			s.writeError(ctx, w, err)
			return
		}
	}
	resp, err := s.handler.MITMCaptures(ctx, filter)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if resp.Items == nil {
		resp.Items = []mitm.EntrySummary{}
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleClearMITMCaptures(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.handler.ClearMITMCaptures(ctx); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMITMCaptureDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMCaptureDetailRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		s.writeError(ctx, w, fmt.Errorf("%w: capture id is required", ErrInvalidRequest))
		return
	}
	resp, err := s.handler.MITMCaptureDetail(ctx, req)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMITMExportEntries(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var filter mitm.CaptureFilter
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &filter); err != nil {
			s.writeError(ctx, w, err)
			return
		}
	}
	entries, err := s.handler.MITMExportEntries(ctx, filter)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if entries == nil {
		entries = []mitm.Entry{}
	}
	s.writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleUpsertMITMRewrite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var rule mitm.RewriteRule
	if err := decodeJSON(w, r, &rule); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.UpsertMITMRewrite(ctx, rule); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoveMITMRewrite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMRemoveRewriteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		s.writeError(ctx, w, fmt.Errorf("%w: rewrite id is required", ErrInvalidRequest))
		return
	}
	if err := s.handler.RemoveMITMRewrite(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSyncMITMState(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req MITMSyncStateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.SyncMITMState(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
