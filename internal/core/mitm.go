package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/rayz2099/kite/internal/mitm"
)

// ErrMITMUnavailable 表示当前运行的 sing-box Core 未挂载 MITM 引擎。
var ErrMITMUnavailable = errors.New("mitm engine unavailable")

func (m *Manager) startMITMCaptureLocked(coreCtx context.Context) {
	if m.mitmBuf == nil {
		m.mitmBuf = mitm.NewCaptureBuffer(mitm.DefaultCaptureCapacity)
	}
	engine := service.FromContext[adapter.MITMEngine](coreCtx)
	if engine == nil {
		return
	}
	events, unsub := engine.SubscribeCapture()
	m.mitmWG.Add(1)
	go func() {
		defer m.mitmWG.Done()
		defer unsub()
		for {
			select {
			case <-coreCtx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				if !engine.Enabled() {
					continue
				}
				m.mitmBuf.Record(mapMITMEvent(ev))
			}
		}
	}()
}

// MITMStatus 返回运行中 Core MITM 引擎的启用态、抓包暂停态、生效范围列表与缓存条目数。
func (m *Manager) MITMStatus() (enabled bool, paused bool, scopes []mitm.Scope, captureCount int) {
	m.mu.Lock()
	coreCtx := m.coreCtx
	inst := m.instance
	buf := m.mitmBuf
	m.mu.Unlock()

	if buf != nil {
		paused = buf.Paused()
		captureCount = buf.Count()
	}
	if inst == nil || coreCtx == nil {
		return false, paused, []mitm.Scope{}, captureCount
	}
	engine := service.FromContext[adapter.MITMEngine](coreCtx)
	if engine == nil {
		return false, paused, []mitm.Scope{}, captureCount
	}
	rawScopes := engine.Scopes()
	scopes = make([]mitm.Scope, 0, len(rawScopes))
	for _, s := range rawScopes {
		scopes = append(scopes, mitm.Scope{
			ID:           s.ID,
			Domain:       slices.Clone(s.Domain),
			DomainSuffix: slices.Clone(s.DomainSuffix),
			ProcessName:  slices.Clone(s.ProcessName),
			ProcessID:    slices.Clone(s.ProcessID),
			ClientIP:     slices.Clone(s.ClientIP),
		})
	}
	return engine.Enabled(), paused, scopes, captureCount
}

// SetMITMEnabled 实时切换运行中 Core 的 HTTPS 解密开关，无需重启 Core。
func (m *Manager) SetMITMEnabled(enabled bool) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	if err := engine.SetEnabled(enabled); err != nil {
		return fmt.Errorf("set mitm enabled: %w", err)
	}
	return nil
}

// AddMITMScope 向运行中 Core 的 MITM 引擎热添加抓包范围。
func (m *Manager) AddMITMScope(scope mitm.Scope) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	if err := engine.AddScope(toAdapterScope(scope)); err != nil {
		return fmt.Errorf("add mitm scope: %w", err)
	}
	return nil
}

// RemoveMITMScope 从运行中 Core 的 MITM 引擎热移除指定 ID 的抓包范围。
func (m *Manager) RemoveMITMScope(id string) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	if err := engine.RemoveScope(id); err != nil {
		return fmt.Errorf("remove mitm scope: %w", err)
	}
	return nil
}

// UpsertMITMRewrite 向运行中 Core 热安装或更新一条 HTTP 重写规则。
func (m *Manager) UpsertMITMRewrite(rule mitm.RewriteRule) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	// 忽略移除不存在条目时的错误，使增/改统一走幂等 upsert。
	_ = engine.RemoveFilter(rule.ID)
	if !rule.Enabled {
		return nil
	}
	if err := engine.AddFilter(toAdapterFilter(rule)); err != nil {
		return fmt.Errorf("add mitm rewrite: %w", err)
	}
	return nil
}

// RemoveMITMRewrite 从运行中 Core 热移除指定 ID 的 HTTP 重写规则。
func (m *Manager) RemoveMITMRewrite(id string) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	if err := engine.RemoveFilter(id); err != nil {
		return fmt.Errorf("remove mitm rewrite: %w", err)
	}
	return nil
}

// SyncMITMState 原子替换运行中 Core 的生效 Scopes、编译后 Rewrites、媒体跳过策略与白名单限制态。
func (m *Manager) SyncMITMState(scopes []mitm.Scope, rewrites []mitm.RewriteRule, skipMediaBody bool, scopeRestricted bool) error {
	engine, err := m.mitmEngine()
	if err != nil {
		return err
	}
	adapterScopes := make([]adapter.MITMScope, 0, len(scopes))
	for _, s := range scopes {
		adapterScopes = append(adapterScopes, toAdapterScope(s))
	}
	adapterFilters := make([]adapter.MITMFilter, 0, len(rewrites))
	for _, r := range rewrites {
		if !r.Enabled {
			continue
		}
		adapterFilters = append(adapterFilters, toAdapterFilter(r))
	}
	if err := engine.ReplaceState(adapterScopes, adapterFilters, skipMediaBody, scopeRestricted); err != nil {
		return fmt.Errorf("sync mitm state: %w", err)
	}
	return nil
}

// MITMCaptures 查询当前抓包环形缓冲中符合筛选条件的摘要列表及进程/设备/域名统计。
func (m *Manager) MITMCaptures(filter mitm.CaptureFilter) mitm.CaptureListResult {
	if m.mitmBuf == nil {
		return mitm.CaptureListResult{Items: []mitm.EntrySummary{}}
	}
	return m.mitmBuf.List(filter)
}

// MITMCaptureDetail 按 ID 读取单条完整抓包记录与自动解压后的明文正文。
func (m *Manager) MITMCaptureDetail(id string) (mitm.Entry, error) {
	if m.mitmBuf == nil {
		return mitm.Entry{}, mitm.ErrCaptureNotFound
	}
	return m.mitmBuf.Get(id)
}

// MITMExportEntries 按筛选条件导出解码后的完整抓包条目集合，供 HAR 导出使用。
func (m *Manager) MITMExportEntries(filter mitm.CaptureFilter) []mitm.Entry {
	if m.mitmBuf == nil {
		return nil
	}
	return m.mitmBuf.AllMatching(filter)
}

// ClearMITMCaptures 清空当前抓包缓冲区。
func (m *Manager) ClearMITMCaptures() {
	if m.mitmBuf != nil {
		m.mitmBuf.Clear()
	}
}

// SetMITMPaused 暂停或恢复向抓包缓冲区写入新事件。
func (m *Manager) SetMITMPaused(paused bool) {
	if m.mitmBuf != nil {
		m.mitmBuf.SetPaused(paused)
	}
}

func (m *Manager) mitmEngine() (adapter.MITMEngine, error) {
	m.mu.Lock()
	inst := m.instance
	coreCtx := m.coreCtx
	m.mu.Unlock()

	if inst == nil || coreCtx == nil {
		return nil, ErrNotRunning
	}
	engine := service.FromContext[adapter.MITMEngine](coreCtx)
	if engine == nil {
		return nil, ErrMITMUnavailable
	}
	return engine, nil
}

func toAdapterScope(s mitm.Scope) adapter.MITMScope {
	return adapter.MITMScope{
		ID:           s.ID,
		Domain:       slices.Clone(s.Domain),
		DomainSuffix: slices.Clone(s.DomainSuffix),
		ProcessName:  slices.Clone(s.ProcessName),
		ProcessID:    slices.Clone(s.ProcessID),
		ClientIP:     slices.Clone(s.ClientIP),
	}
}

func toAdapterFilter(r mitm.RewriteRule) adapter.MITMFilter {
	var reqPatch *adapter.MITMHeaderPatch
	if len(r.RequestSet) > 0 || len(r.RequestRemove) > 0 {
		reqPatch = &adapter.MITMHeaderPatch{
			Set:    maps.Clone(r.RequestSet),
			Remove: slices.Clone(r.RequestRemove),
		}
	}
	var respPatch *adapter.MITMHeaderPatch
	if len(r.ResponseSet) > 0 || len(r.ResponseRemove) > 0 {
		respPatch = &adapter.MITMHeaderPatch{
			Set:    maps.Clone(r.ResponseSet),
			Remove: slices.Clone(r.ResponseRemove),
		}
	}
	return adapter.MITMFilter{
		ID:       r.ID,
		Type:     r.Type,
		Priority: r.Priority,
		When: adapter.MITMFilterWhen{
			URLRegex: r.URLRegex,
			Method:   slices.Clone(r.Methods),
		},
		Request:         reqPatch,
		Response:        respPatch,
		Status:             r.Status,
		Target:             r.Target,
		InsecureSkipVerify: r.InsecureSkipVerify,
		MockBody:           r.MockBody,
		BodyPattern:        r.BodyPattern,
		BodyReplacement:    r.BodyReplacement,
	}
}

func mapMITMEvent(ev adapter.MITMCaptureEvent) mitm.Entry {
	return mitm.Entry{
		SessionID:             ev.SessionID,
		RequestID:             ev.RequestID,
		Complete:              ev.Complete,
		Kind:                  ev.Kind,
		ErrorCategory:         ev.ErrorCategory,
		TLSVersion:            ev.TLSVersion,
		TLSResumed:            ev.TLSResumed,
		EarlyDataSkipped:      ev.EarlyDataSkipped,
		WSState:               ev.WSState,
		WSUpFrames:            ev.WSUpFrames,
		WSDownFrames:          ev.WSDownFrames,
		WSCloseCode:           ev.WSCloseCode,
		WSCloseReason:         ev.WSCloseReason,
		Timestamp:             ev.Timestamp,
		DurationMs:            ev.DurationMs,
		Scheme:                ev.Scheme,
		Host:                  ev.Host,
		Method:                ev.Method,
		Path:                  ev.Path,
		Status:                ev.Status,
		ALPN:                  ev.ALPN,
		ClientIP:              ev.ClientIP,
		ProcessName:           ev.ProcessName,
		ProcessPath:           ev.ProcessPath,
		ProcessID:             ev.ProcessID,
		RequestHeaders:        ev.RequestHeaders,
		ResponseHeaders:       ev.ResponseHeaders,
		ResponseTrailers:      ev.ResponseTrailers,
		RequestBody:           slices.Clone(ev.RequestBody),
		ResponseBody:          slices.Clone(ev.ResponseBody),
		RequestBodySize:       ev.RequestBodySize,
		ResponseBodySize:      ev.ResponseBodySize,
		RequestBodyTruncated:  ev.RequestBodyTruncated,
		ResponseBodyTruncated: ev.ResponseBodyTruncated,
		Warning:               ev.Warning,
	}
}
