package mitm

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	// DefaultCaptureCapacity 内存中最多保留最近 2000 条明文抓包记录（环形缓冲淘汰最早条目）。
	DefaultCaptureCapacity = 2000
	maxDecodedBodyBytes    = 4 << 20
)

// Entry 描述一条完整的明文 HTTP(S) 抓包会话记录（内存态，不写盘）。
type Entry struct {
	ID                    string              `json:"id"`
	SessionID             string              `json:"sessionId"`
	RequestID             string              `json:"requestId,omitempty"`
	Complete              bool                `json:"complete"`
	Kind                  string              `json:"kind,omitempty"`
	ErrorCategory         string              `json:"errorCategory,omitempty"`
	TLSVersion            string              `json:"tlsVersion,omitempty"`
	TLSResumed            bool                `json:"tlsResumed,omitempty"`
	EarlyDataSkipped      int64               `json:"earlyDataSkipped,omitempty"`
	WSState               string              `json:"wsState,omitempty"`
	WSUpFrames            int64               `json:"wsUpFrames,omitempty"`
	WSDownFrames          int64               `json:"wsDownFrames,omitempty"`
	WSCloseCode           int                 `json:"wsCloseCode,omitempty"`
	WSCloseReason         string              `json:"wsCloseReason,omitempty"`
	Timestamp             int64               `json:"timestamp"`
	DurationMs            int64               `json:"durationMs"`
	Scheme                string              `json:"scheme"`
	Host                  string              `json:"host"`
	Method                string              `json:"method"`
	Path                  string              `json:"path"`
	Status                int                 `json:"status"`
	ALPN                  string              `json:"alpn,omitempty"`
	ClientIP              string              `json:"clientIp,omitempty"`
	ProcessName           string              `json:"processName,omitempty"`
	ProcessPath           string              `json:"processPath,omitempty"`
	ProcessID             uint32              `json:"processId,omitempty"`
	RequestHeaders        map[string][]string `json:"requestHeaders,omitempty"`
	ResponseHeaders       map[string][]string `json:"responseHeaders,omitempty"`
	ResponseTrailers      map[string][]string `json:"responseTrailers,omitempty"`
	RequestBody           []byte              `json:"requestBody,omitempty"`
	ResponseBody          []byte              `json:"responseBody,omitempty"`
	RequestBodySize       int64               `json:"requestBodySize"`
	ResponseBodySize      int64               `json:"responseBodySize"`
	RequestBodyTruncated  bool                `json:"requestBodyTruncated,omitempty"`
	ResponseBodyTruncated bool                `json:"responseBodyTruncated,omitempty"`
	DecodedRequestBody    string              `json:"decodedRequestBody,omitempty"`
	DecodedResponseBody   string              `json:"decodedResponseBody,omitempty"`
	RequestBodyFormat     string              `json:"requestBodyFormat,omitempty"`
	ResponseBodyFormat    string              `json:"responseBodyFormat,omitempty"`
	RequestBodyHex        string              `json:"requestBodyHex,omitempty"`
	ResponseBodyHex       string              `json:"responseBodyHex,omitempty"`
	ResponseBodyBase64    string              `json:"responseBodyBase64,omitempty"`
	RequestBinary         bool                `json:"requestBinary,omitempty"`
	ResponseBinary        bool                `json:"responseBinary,omitempty"`
	ContentType           string              `json:"contentType,omitempty"`
	Warning               string              `json:"warning,omitempty"`
}

// EntrySummary 为列表视图提供的轻量摘要（不携带大体积请求/响应 Body）。
type EntrySummary struct {
	ID               string `json:"id"`
	SessionID        string `json:"sessionId,omitempty"`
	Complete         bool   `json:"complete"`
	Kind             string `json:"kind,omitempty"`
	ErrorCategory    string `json:"errorCategory,omitempty"`
	TLSVersion       string `json:"tlsVersion,omitempty"`
	TLSResumed       bool   `json:"tlsResumed,omitempty"`
	EarlyDataSkipped int64  `json:"earlyDataSkipped,omitempty"`
	WSState          string `json:"wsState,omitempty"`
	WSUpFrames       int64  `json:"wsUpFrames,omitempty"`
	WSDownFrames     int64  `json:"wsDownFrames,omitempty"`
	WSCloseCode      int    `json:"wsCloseCode,omitempty"`
	WSCloseReason    string `json:"wsCloseReason,omitempty"`
	Timestamp        int64  `json:"timestamp"`
	DurationMs       int64  `json:"durationMs"`
	Scheme           string `json:"scheme"`
	Host             string `json:"host"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	Status           int    `json:"status"`
	ALPN             string `json:"alpn,omitempty"`
	ClientIP         string `json:"clientIp,omitempty"`
	ProcessName      string `json:"processName,omitempty"`
	ProcessPath      string `json:"processPath,omitempty"`
	ProcessID        uint32 `json:"processId,omitempty"`
	RequestBodySize  int64  `json:"requestBodySize"`
	ResponseBodySize int64  `json:"responseBodySize"`
	ContentType      string `json:"contentType,omitempty"`
	Warning          string `json:"warning,omitempty"`
}

// CaptureFilter 定义按左侧三栏树（进程 / 移动设备 IP / 域名）、多选 ID 列表与关键词组合筛选条件。
type CaptureFilter struct {
	Process  string   `json:"process,omitempty"`
	ClientIP string   `json:"clientIp,omitempty"`
	Domain   string   `json:"domain,omitempty"`
	Search   string   `json:"search,omitempty"`
	IDs      []string `json:"ids,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

// GroupCount 表示左侧树状分组中的单个节点计数。
type GroupCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Path  string `json:"path,omitempty"`
}

// CaptureGroups 按 Proxyman 风格汇总当前缓冲内的本机进程、移动设备 IP 与域名分组计数。
type CaptureGroups struct {
	Processes []GroupCount `json:"processes"`
	Devices   []GroupCount `json:"devices"`
	Domains   []GroupCount `json:"domains"`
}

// CaptureListResult 返回筛选后的抓包列表与全量树状分组统计。
type CaptureListResult struct {
	Total  int            `json:"total"`
	Paused bool           `json:"paused"`
	Groups CaptureGroups  `json:"groups"`
	Items  []EntrySummary `json:"items"`
}

// CaptureBuffer 以线程安全的有界切片维护最近抓包记录，支持按 RequestID 合并请求头/体两阶段事件。
type CaptureBuffer struct {
	mu       sync.RWMutex
	capacity int
	paused   atomic.Bool
	seq      atomic.Uint64
	entries  []Entry
	index    map[string]int
}

// NewCaptureBuffer 创建指定容量的抓包环形缓存，capacity <= 0 时使用默认上限 DefaultCaptureCapacity。
func NewCaptureBuffer(capacity int) *CaptureBuffer {
	if capacity <= 0 {
		capacity = DefaultCaptureCapacity
	}
	return &CaptureBuffer{
		capacity: capacity,
		entries:  make([]Entry, 0, min(capacity, 256)),
		index:    make(map[string]int, min(capacity, 256)),
	}
}

// SetPaused 控制是否暂停写入新抓包事件。
func (b *CaptureBuffer) SetPaused(paused bool) {
	b.paused.Store(paused)
}

// Paused 返回当前是否处于暂停记录状态。
func (b *CaptureBuffer) Paused() bool {
	return b.paused.Load()
}

// Record 写入或合并一条抓包记录；若已暂停则静默丢弃新事件（仍保持已有缓存可查询）。
func (b *CaptureBuffer) Record(entry Entry) {
	if b.paused.Load() {
		return
	}
	id := strings.TrimSpace(entry.ID)
	if id == "" {
		if entry.RequestID != "" {
			id = entry.RequestID
		} else if entry.SessionID != "" {
			id = entry.SessionID + "-" + strconv.FormatUint(b.seq.Add(1), 10)
		} else {
			id = "cap-" + strconv.FormatUint(b.seq.Add(1), 10)
		}
		entry.ID = id
	}
	if entry.ContentType == "" {
		entry.ContentType = headerFirstValue(entry.ResponseHeaders, "Content-Type")
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if entry.RequestID != "" {
		if idx, exists := b.index[entry.RequestID]; exists && idx >= 0 && idx < len(b.entries) {
			b.entries[idx] = mergeCaptureEntry(b.entries[idx], entry)
			return
		}
	}

	if len(b.entries) >= b.capacity {
		evictCount := max(1, len(b.entries)-b.capacity+1)
		b.entries = append(b.entries[:0], b.entries[evictCount:]...)
		b.rebuildIndexLocked()
	}

	idx := len(b.entries)
	b.entries = append(b.entries, entry)
	b.index[entry.ID] = idx
	if entry.RequestID != "" {
		b.index[entry.RequestID] = idx
	}
}

func (b *CaptureBuffer) rebuildIndexLocked() {
	clear(b.index)
	for i, e := range b.entries {
		b.index[e.ID] = i
		if e.RequestID != "" {
			b.index[e.RequestID] = i
		}
	}
}

func mergeCaptureEntry(prev, next Entry) Entry {
	merged := next
	merged.ID = prev.ID
	if merged.SessionID == "" {
		merged.SessionID = prev.SessionID
	}
	if merged.Method == "" {
		merged.Method = prev.Method
	}
	if merged.ProcessPath == "" {
		merged.ProcessPath = prev.ProcessPath
	}
	if merged.Path == "" {
		merged.Path = prev.Path
	}
	if merged.Scheme == "" {
		merged.Scheme = prev.Scheme
	}
	if merged.Kind == "" {
		merged.Kind = prev.Kind
	}
	if merged.ErrorCategory == "" {
		merged.ErrorCategory = prev.ErrorCategory
	}
	if merged.TLSVersion == "" {
		merged.TLSVersion = prev.TLSVersion
	}
	if !merged.TLSResumed && prev.TLSResumed {
		merged.TLSResumed = true
	}
	if merged.EarlyDataSkipped == 0 && prev.EarlyDataSkipped > 0 {
		merged.EarlyDataSkipped = prev.EarlyDataSkipped
	}
	if merged.WSState == "" {
		merged.WSState = prev.WSState
	}
	if merged.WSUpFrames == 0 && prev.WSUpFrames > 0 {
		merged.WSUpFrames = prev.WSUpFrames
	}
	if merged.WSDownFrames == 0 && prev.WSDownFrames > 0 {
		merged.WSDownFrames = prev.WSDownFrames
	}
	if merged.WSCloseCode == 0 && prev.WSCloseCode != 0 {
		merged.WSCloseCode = prev.WSCloseCode
	}
	if merged.WSCloseReason == "" {
		merged.WSCloseReason = prev.WSCloseReason
	}
	if len(merged.RequestHeaders) == 0 {
		merged.RequestHeaders = prev.RequestHeaders
	}
	if len(merged.ResponseTrailers) == 0 {
		merged.ResponseTrailers = prev.ResponseTrailers
	}
	if len(merged.RequestBody) == 0 && len(prev.RequestBody) > 0 {
		merged.RequestBody = prev.RequestBody
		merged.RequestBodySize = prev.RequestBodySize
		merged.RequestBodyTruncated = prev.RequestBodyTruncated
	}
	return merged
}

// Clear 清空当前缓冲区内全部抓包记录。
func (b *CaptureBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = b.entries[:0]
	clear(b.index)
}

// Count 返回当前已缓存的抓包条目数。
func (b *CaptureBuffer) Count() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries)
}

// List 按时间倒序返回符合筛选条件的轻量摘要列表及全量树状分组计数。
func (b *CaptureBuffer) List(filter CaptureFilter) CaptureListResult {
	b.mu.RLock()
	snapshot := make([]Entry, len(b.entries))
	copy(snapshot, b.entries)
	b.mu.RUnlock()

	groups := buildCaptureGroups(snapshot)
	idSet := buildIDFilterSet(filter.IDs)
	limit := filter.Limit
	if limit <= 0 || limit > b.capacity {
		limit = b.capacity
	}

	items := make([]EntrySummary, 0, min(limit, len(snapshot)))
	for i := len(snapshot) - 1; i >= 0; i-- {
		e := snapshot[i]
		if !matchesCaptureFilter(e, filter, idSet) {
			continue
		}
		items = append(items, summarizeEntry(e))
		if len(items) >= limit {
			break
		}
	}

	return CaptureListResult{
		Total:  len(snapshot),
		Paused: b.paused.Load(),
		Groups: groups,
		Items:  items,
	}
}

// Get 按 ID 返回完整抓包详情，并在读取时自动解压并按格式解码请求体、响应体与 Hex 视图。
func (b *CaptureBuffer) Get(id string) (Entry, error) {
	b.mu.RLock()
	idx, ok := b.index[strings.TrimSpace(id)]
	if !ok || idx < 0 || idx >= len(b.entries) {
		b.mu.RUnlock()
		return Entry{}, fmt.Errorf("id %q: %w", id, ErrCaptureNotFound)
	}
	entry := b.entries[idx]
	b.mu.RUnlock()

	populateEntryPreview(&entry)
	return entry, nil
}

// AllMatching 返回所有符合筛选条件的完整 Entry（解码后），供 HAR 批量导出使用。
func (b *CaptureBuffer) AllMatching(filter CaptureFilter) []Entry {
	b.mu.RLock()
	snapshot := make([]Entry, len(b.entries))
	copy(snapshot, b.entries)
	b.mu.RUnlock()

	idSet := buildIDFilterSet(filter.IDs)
	out := make([]Entry, 0, len(snapshot))
	for _, e := range snapshot {
		if !matchesCaptureFilter(e, filter, idSet) {
			continue
		}
		populateEntryPreview(&e)
		out = append(out, e)
	}
	return out
}

func populateEntryPreview(entry *Entry) {
	reqCT := headerFirstValue(entry.RequestHeaders, "Content-Type")
	reqCE := headerFirstValue(entry.RequestHeaders, "Content-Encoding")
	reqGE := headerFirstValue(entry.RequestHeaders, "Grpc-Encoding")
	reqRes := decodeBodyWithFormat(entry.RequestBody, reqCT, reqCE, reqGE)
	entry.DecodedRequestBody = reqRes.Text
	entry.RequestBodyFormat = reqRes.Format
	entry.RequestBodyHex = reqRes.HexDump
	entry.RequestBinary = reqRes.IsBinary

	respCT := entry.ContentType
	if respCT == "" {
		respCT = headerFirstValue(entry.ResponseHeaders, "Content-Type")
	}
	respCE := headerFirstValue(entry.ResponseHeaders, "Content-Encoding")
	respGE := headerFirstValue(entry.ResponseHeaders, "Grpc-Encoding")
	respRes := decodeBodyWithFormat(entry.ResponseBody, respCT, respCE, respGE)
	entry.DecodedResponseBody = respRes.Text
	entry.ResponseBodyFormat = respRes.Format
	entry.ResponseBodyHex = respRes.HexDump
	entry.ResponseBodyBase64 = respRes.Base64
	entry.ResponseBinary = respRes.IsBinary
}

func summarizeEntry(e Entry) EntrySummary {
	return EntrySummary{
		ID:               e.ID,
		SessionID:        e.SessionID,
		Complete:         e.Complete,
		Kind:             e.Kind,
		ErrorCategory:    e.ErrorCategory,
		TLSVersion:       e.TLSVersion,
		TLSResumed:       e.TLSResumed,
		EarlyDataSkipped: e.EarlyDataSkipped,
		WSState:          e.WSState,
		WSUpFrames:       e.WSUpFrames,
		WSDownFrames:     e.WSDownFrames,
		WSCloseCode:      e.WSCloseCode,
		WSCloseReason:    e.WSCloseReason,
		Timestamp:        e.Timestamp,
		DurationMs:       e.DurationMs,
		Scheme:           e.Scheme,
		Host:             e.Host,
		Method:           e.Method,
		Path:             e.Path,
		Status:           e.Status,
		ALPN:             e.ALPN,
		ClientIP:         e.ClientIP,
		ProcessName:      e.ProcessName,
		ProcessPath:      e.ProcessPath,
		ProcessID:        e.ProcessID,
		RequestBodySize:  e.RequestBodySize,
		ResponseBodySize: e.ResponseBodySize,
		ContentType:      e.ContentType,
		Warning:          e.Warning,
	}
}

func buildCaptureGroups(entries []Entry) CaptureGroups {
	procMap := make(map[string]int)
	procPaths := make(map[string]string)
	devMap := make(map[string]int)
	domMap := make(map[string]int)

	for _, e := range entries {
		if e.ProcessName != "" {
			procMap[e.ProcessName]++
			if e.ProcessPath != "" && procPaths[e.ProcessName] == "" {
				procPaths[e.ProcessName] = e.ProcessPath
			}
		}
		if e.ClientIP != "" && !isLoopbackLabel(e.ClientIP) {
			devMap[e.ClientIP]++
		}
		if e.Host != "" {
			domMap[strings.ToLower(e.Host)]++
		}
	}

	return CaptureGroups{
		Processes: sortGroupCounts(procMap, procPaths),
		Devices:   sortGroupCounts(devMap, nil),
		Domains:   sortGroupCounts(domMap, nil),
	}
}

func sortGroupCounts(counts map[string]int, paths map[string]string) []GroupCount {
	out := make([]GroupCount, 0, len(counts))
	for name, count := range counts {
		var p string
		if paths != nil {
			p = paths[name]
		}
		out = append(out, GroupCount{Name: name, Count: count, Path: p})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func isLoopbackLabel(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1"
}

func buildIDFilterSet(ids []string) map[string]struct{} {
	if len(ids) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}

func matchesCaptureFilter(e Entry, filter CaptureFilter, idSet map[string]struct{}) bool {
	if len(idSet) > 0 {
		if _, ok := idSet[e.ID]; !ok {
			return false
		}
	}
	if filter.Process != "" && !strings.EqualFold(e.ProcessName, strings.TrimSpace(filter.Process)) {
		return false
	}
	if filter.ClientIP != "" && strings.TrimSpace(e.ClientIP) != strings.TrimSpace(filter.ClientIP) {
		return false
	}
	if filter.Domain != "" && !strings.EqualFold(e.Host, strings.TrimSpace(filter.Domain)) {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Search)); q != "" {
		statusStr := strconv.Itoa(e.Status)
		matched := strings.Contains(strings.ToLower(e.Host), q) ||
			strings.Contains(strings.ToLower(e.Path), q) ||
			strings.Contains(strings.ToLower(e.Method), q) ||
			strings.Contains(strings.ToLower(e.ProcessName), q) ||
			strings.Contains(strings.ToLower(e.ClientIP), q) ||
			strings.Contains(statusStr, q)
		if !matched {
			return false
		}
	}
	return true
}

func headerFirstValue(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func decompressBody(raw []byte, contentEncoding string) []byte {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc == "" || enc == "identity" {
		return raw
	}
	var (
		reader io.Reader
		closeR func()
	)
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw
		}
		reader = gr
		closeR = func() { _ = gr.Close() }
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw
		}
		reader = zr
		closeR = func() { _ = zr.Close() }
	case "br":
		reader = brotli.NewReader(bytes.NewReader(raw))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw
		}
		reader = zr
		closeR = zr.Close
	default:
		return raw
	}
	if closeR != nil {
		defer closeR()
	}

	out, err := io.ReadAll(io.LimitReader(reader, maxDecodedBodyBytes))
	if err != nil && len(out) == 0 {
		return raw
	}
	return out
}

func isPrintableUTF8(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for _, b := range data {
		// 排除 NUL 及除 \t/\n/\r 外的 ASCII 控制字符，避免 Protobuf 长度前缀被误判成可读文本。
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
			return false
		}
	}
	return true
}
