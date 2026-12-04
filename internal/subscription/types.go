package subscription

import (
	"errors"
	"fmt"
	"strings"
)

// Format 表示订阅源载荷格式，用于显式指定或自动识别解析策略。
type Format string

const (
	// FormatAuto 根据载荷结构自动识别订阅格式，避免调用方硬编码来源类型。
	FormatAuto Format = "auto"
	// FormatClash 表示 Clash YAML 格式（支持原始 YAML 或 Base64 编码的 YAML）。
	FormatClash Format = "clash"
	// FormatSSURL 表示按行分隔的明文代理 URI 列表。
	FormatSSURL Format = "ss-url"
	// FormatSSURLB64 表示整体 Base64 编码的代理 URI 列表。
	FormatSSURLB64 Format = "ss-url-b64"
	// FormatSingBox 表示原生 sing-box JSON 配置，用于直接透传而非重新模板合成。
	FormatSingBox Format = "sing-box"
	// FormatSIP008 表示 Shadowsocks SIP008 JSON 节点列表格式。
	FormatSIP008 Format = "sip008"
)

var (
	// ErrEmptyPayload 表示订阅内容为空，无法继续解析。
	ErrEmptyPayload = errors.New("empty subscription payload")
	// ErrUnsupportedFormat 表示订阅格式不在支持范围内或无法识别。
	ErrUnsupportedFormat = errors.New("unsupported subscription format")
	// ErrNoValidNodes 表示解析或过滤后未产出任何可用出站节点。
	ErrNoValidNodes = errors.New("no valid proxy nodes produced")
	// ErrInvalidURL 表示订阅地址不合法或协议不受支持。
	ErrInvalidURL = errors.New("invalid subscription url")
	// ErrInvalidLocalPath 表示本地订阅文件路径不合法或不是普通文件。
	ErrInvalidLocalPath = errors.New("invalid local subscription path")
	// ErrPayloadTooLarge 表示订阅响应体超出允许的最大字节限制。
	ErrPayloadTooLarge = errors.New("subscription payload exceeds size limit")
	// ErrUnexpectedStatus 表示远程订阅接口未返回 HTTP 200 状态码。
	ErrUnexpectedStatus = errors.New("unexpected http status")
	// ErrInvalidExcludePattern 表示用户配置的节点排除正则表达式语法不合法。
	ErrInvalidExcludePattern = errors.New("invalid exclude regex pattern")
)

// UserInfo 保存机场通过 Subscription-Userinfo 响应头返回的流量配额与到期时间戳（字节与 Unix 秒）。
type UserInfo struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}

// FetchOptions 定义单次 HTTP(S) 订阅拉取参数，显式指定代理与 User-Agent。
type FetchOptions struct {
	URL       string
	ProxyURL  string
	UserAgent string
}

// FetchResponse 封装单次远程订阅拉取结果，包含原始字节载荷与可选的机场流量元数据。
type FetchResponse struct {
	Body     []byte
	UserInfo *UserInfo
}

// ParseOptions 控制订阅解析时的节点过滤策略。
type ParseOptions struct {
	// ExcludePattern 为可选的自定义排除正则，命中节点名或出站 tag 时跳过该节点。
	ExcludePattern string
	// DisableDefaultInfoFilter 仅在显式需要保留机场流量/到期提示伪节点时设为 true。
	DisableDefaultInfoFilter bool
}

// HTTPStatusError 携带具体的非 200 HTTP 状态码并包装 ErrUnexpectedStatus，便于上层按状态码精确分流。
type HTTPStatusError struct {
	Host       string
	StatusCode int
}

// Error 返回包含主机名与状态码的错误描述。
func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("fetch %s status %d: %s", e.Host, e.StatusCode, ErrUnexpectedStatus.Error())
}

// Unwrap 暴露底层 ErrUnexpectedStatus 以兼容 errors.Is 判错。
func (e *HTTPStatusError) Unwrap() error {
	return ErrUnexpectedStatus
}

// ParseFormat 校验并规范化外部传入的格式字符串，拒绝未知格式以避免静默回退。
func ParseFormat(raw string) (Format, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return FormatAuto, nil
	}

	candidate := Format(lower)
	switch candidate {
	case FormatAuto, FormatClash, FormatSSURL, FormatSSURLB64, FormatSingBox, FormatSIP008:
		return candidate, nil
	default:
		return "", fmt.Errorf("parse format %q: %w", raw, ErrUnsupportedFormat)
	}
}

// ParseResult 保存单次订阅解析的标准化产物，供 Profile 模板合成或原生校验使用。
type ParseResult struct {
	// Format 记录实际生效的订阅格式（在 FormatAuto 模式下为自动识别结果）。
	Format Format
	// Nodes 保存转换后的 sing-box 出站节点 JSON 对象列表。
	Nodes []map[string]any
	// NativeConfig 仅在 FormatSingBox 时填充，保留校验通过的原生 sing-box JSON 字节。
	NativeConfig []byte
}

type rawNode struct {
	source string
	name   string
	tag    string
	kind   string
	server string
	port   int
	fields map[string]any
}
