package mitm

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/url"
	"strings"
)

const (
	maxHexPreviewBytes   = 32 * 1024
	maxImagePreviewBytes = 1 << 20
	maxProtobufDepth     = 8
	maxProtobufFieldNum  = 536870911
)

type decodedBodyResult struct {
	Text     string
	Format   string
	HexDump  string
	Base64   string
	IsBinary bool
}

// decodeBodyWithFormat 对原始请求/响应体执行 Content-Encoding 解压，并按媒体类型与协议帧特征生成可读文本、格式标识与 Hex 视图。
func decodeBodyWithFormat(raw []byte, contentType, contentEncoding, grpcEncoding string) decodedBodyResult {
	if len(raw) == 0 {
		return decodedBodyResult{}
	}

	decoded := decompressBody(raw, contentEncoding)
	hexDump := formatHexDump(decoded, maxHexPreviewBytes)
	mediaType := normalizeMediaType(contentType)

	// 1. gRPC / gRPC-Web（5 字节长度前缀分帧 + 可选帧级压缩 + Schemaless Protobuf）
	if strings.HasPrefix(mediaType, "application/grpc") {
		if text, ok := decodeGRPCFrames(decoded, mediaType, grpcEncoding); ok {
			return decodedBodyResult{
				Text:    text,
				Format:  "grpc",
				HexDump: hexDump,
			}
		}
	}

	// 2. 裸 Protobuf（显式 Protobuf Content-Type 或严格 wire 校验命中的 octet-stream）
	if isProtobufMediaType(mediaType) || (mediaType == "application/octet-stream" && !isPrintableUTF8(decoded)) {
		if msg, ok := decodeProtobufSchemaless(decoded, 0); ok && len(msg) > 0 {
			if formatted, err := json.MarshalIndent(msg, "", "  "); err == nil {
				return decodedBodyResult{
					Text:    string(formatted),
					Format:  "protobuf",
					HexDump: hexDump,
				}
			}
		}
	}

	// 3. 图片预览（SVG 保持文本展示，其余位图输出 Base64 供前端内联渲染）
	if strings.HasPrefix(mediaType, "image/") {
		if mediaType == "image/svg+xml" && isPrintableUTF8(decoded) {
			return decodedBodyResult{
				Text:    string(decoded),
				Format:  "image",
				HexDump: hexDump,
			}
		}
		var b64 string
		if len(decoded) <= maxImagePreviewBytes {
			b64 = base64.StdEncoding.EncodeToString(decoded)
		}
		return decodedBodyResult{
			Format:   "image",
			HexDump:  hexDump,
			Base64:   b64,
			IsBinary: true,
		}
	}

	// 4. SSE 事件流
	if mediaType == "text/event-stream" && isPrintableUTF8(decoded) {
		return decodedBodyResult{
			Text:    string(decoded),
			Format:  "sse",
			HexDump: hexDump,
		}
	}

	// 5. 表单 x-www-form-urlencoded 解析成键值对 JSON
	if mediaType == "application/x-www-form-urlencoded" && isPrintableUTF8(decoded) {
		if formJSON, ok := decodeFormURLEncoded(decoded); ok {
			return decodedBodyResult{
				Text:    formJSON,
				Format:  "form",
				HexDump: hexDump,
			}
		}
	}

	// 6. 可打印 UTF-8 文本（进一步识别 JSON）
	if isPrintableUTF8(decoded) {
		text := string(decoded)
		format := "text"
		if isJSONMediaType(mediaType) || looksLikeJSON(text) {
			format = "json"
		}
		return decodedBodyResult{
			Text:    text,
			Format:  format,
			HexDump: hexDump,
		}
	}

	return decodedBodyResult{
		Format:   "binary",
		HexDump:  hexDump,
		IsBinary: true,
	}
}

func normalizeMediaType(contentType string) string {
	trimmed := strings.TrimSpace(contentType)
	if trimmed == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		base, _, _ := strings.Cut(trimmed, ";")
		return strings.ToLower(strings.TrimSpace(base))
	}
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func isProtobufMediaType(mediaType string) bool {
	return mediaType == "application/x-protobuf" ||
		mediaType == "application/protobuf" ||
		mediaType == "application/vnd.google.protobuf"
}

func isJSONMediaType(mediaType string) bool {
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func looksLikeJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	return json.Valid([]byte(trimmed))
}

func decodeFormURLEncoded(raw []byte) (string, bool) {
	values, err := url.ParseQuery(string(raw))
	if err != nil || len(values) == 0 {
		return "", false
	}
	flat := make(map[string]any, len(values))
	for k, list := range values {
		if len(list) == 1 {
			flat[k] = list[0]
		} else {
			flat[k] = list
		}
	}
	encoded, err := json.MarshalIndent(flat, "", "  ")
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func decodeGRPCFrames(data []byte, mediaType, grpcEncoding string) (string, bool) {
	payload := data
	if strings.Contains(mediaType, "grpc-web-text") {
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' {
				return -1
			}
			return r
		}, string(data))
		if rawBytes, err := base64.StdEncoding.DecodeString(clean); err == nil {
			payload = rawBytes
		} else if rawBytes, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
			payload = rawBytes
		} else {
			return "", false
		}
	}

	if len(payload) < 5 {
		return "", false
	}

	var frames []map[string]any
	offset := 0
	for offset+5 <= len(payload) {
		flags := payload[offset]
		frameLen := int(binary.BigEndian.Uint32(payload[offset+1 : offset+5]))
		offset += 5
		if frameLen < 0 || offset+frameLen > len(payload) {
			break
		}
		frameBytes := payload[offset : offset+frameLen]
		offset += frameLen

		// gRPC-Web Trailer 帧标记位为 0x80，内容为 HTTP/1.1 风格 ASCII Trailer 键值行。
		if flags&0x80 != 0 {
			frames = append(frames, map[string]any{
				"frame":    len(frames) + 1,
				"type":     "trailers",
				"trailers": string(frameBytes),
			})
			continue
		}

		msgBytes := frameBytes
		compressed := flags&0x01 != 0
		if compressed && grpcEncoding != "" {
			msgBytes = decompressBody(frameBytes, grpcEncoding)
		}

		frameObj := map[string]any{
			"frame":      len(frames) + 1,
			"compressed": compressed,
			"size":       len(frameBytes),
		}
		if decodedMsg, ok := decodeProtobufSchemaless(msgBytes, 0); ok {
			frameObj["message"] = decodedMsg
		} else if isPrintableUTF8(msgBytes) {
			frameObj["text"] = string(msgBytes)
		} else {
			frameObj["hex"] = hex.EncodeToString(msgBytes)
		}
		frames = append(frames, frameObj)
	}

	if len(frames) == 0 {
		return "", false
	}

	var out []byte
	var err error
	if len(frames) == 1 {
		out, err = json.MarshalIndent(frames[0], "", "  ")
	} else {
		out, err = json.MarshalIndent(frames, "", "  ")
	}
	if err != nil {
		return "", false
	}
	return string(out), true
}

// decodeProtobufSchemaless 在无 .proto 文件时按 Protobuf Wire Format 递归解析字段号与可读值。
// 若字节流包含非法 wire type、截断 varint 或越界字段号，立即返回 false 以避免将普通二进制误解码为伪结构。
func decodeProtobufSchemaless(data []byte, depth int) (map[string]any, bool) {
	if len(data) == 0 || depth > maxProtobufDepth {
		return nil, false
	}
	fields := make(map[string]any)
	idx := 0
	for idx < len(data) {
		tag, n := binary.Uvarint(data[idx:])
		if n <= 0 {
			return nil, false
		}
		idx += n

		fieldNum := tag >> 3
		wireType := tag & 0x07
		if fieldNum == 0 || fieldNum > maxProtobufFieldNum {
			return nil, false
		}
		key := fmt.Sprintf("field_%d", fieldNum)

		var val any
		switch wireType {
		case 0: // Varint
			v, vn := binary.Uvarint(data[idx:])
			if vn <= 0 {
				return nil, false
			}
			idx += vn
			val = v
		case 1: // 64-bit
			if idx+8 > len(data) {
				return nil, false
			}
			val = binary.LittleEndian.Uint64(data[idx : idx+8])
			idx += 8
		case 2: // Length-delimited
			length, ln := binary.Uvarint(data[idx:])
			if ln <= 0 {
				return nil, false
			}
			idx += ln
			if length > uint64(len(data)-idx) {
				return nil, false
			}
			sub := data[idx : idx+int(length)]
			idx += int(length)
			if len(sub) == 0 {
				val = ""
			} else if isPrintableUTF8(sub) {
				val = string(sub)
			} else if nested, ok := decodeProtobufSchemaless(sub, depth+1); ok && len(nested) > 0 {
				val = nested
			} else {
				preview := sub
				if len(preview) > 24 {
					preview = preview[:24]
				}
				val = fmt.Sprintf("<bytes len=%d hex=%s>", len(sub), hex.EncodeToString(preview))
			}
		case 5: // 32-bit
			if idx+4 > len(data) {
				return nil, false
			}
			val = binary.LittleEndian.Uint32(data[idx : idx+4])
			idx += 4
		default:
			return nil, false
		}

		if existing, exists := fields[key]; exists {
			if slice, ok := existing.([]any); ok {
				fields[key] = append(slice, val)
			} else {
				fields[key] = []any{existing, val}
			}
		} else {
			fields[key] = val
		}
	}
	return fields, true
}

func formatHexDump(data []byte, limit int) string {
	if len(data) == 0 {
		return ""
	}
	truncated := false
	view := data
	if limit > 0 && len(view) > limit {
		view = view[:limit]
		truncated = true
	}

	var b strings.Builder
	for off := 0; off < len(view); off += 16 {
		end := min(off+16, len(view))
		chunk := view[off:end]
		fmt.Fprintf(&b, "%08x  ", off)
		for i := 0; i < 16; i++ {
			if i == 8 {
				b.WriteByte(' ')
			}
			if i < len(chunk) {
				fmt.Fprintf(&b, "%02x ", chunk[i])
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString(" |")
		for _, ch := range chunk {
			if ch >= 0x20 && ch <= 0x7e {
				b.WriteByte(ch)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	if truncated {
		fmt.Fprintf(&b, "... (%d bytes omitted)", len(data)-len(view))
	}
	return strings.TrimRight(b.String(), "\n")
}
