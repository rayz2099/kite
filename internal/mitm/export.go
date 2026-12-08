package mitm

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// FormatCURL 将单条抓包请求导出为可直接复现的 curl 命令。
func FormatCURL(entry Entry) string {
	scheme := cmp.Or(entry.Scheme, "https")
	method := cmp.Or(entry.Method, http.MethodGet)
	path := cmp.Or(entry.Path, "/")
	targetURL := fmt.Sprintf("%s://%s%s", scheme, entry.Host, path)

	parts := []string{"curl", "-X", shellSingleQuote(method), shellSingleQuote(targetURL)}

	keys := make([]string, 0, len(entry.RequestHeaders))
	for k := range entry.RequestHeaders {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range entry.RequestHeaders[k] {
			parts = append(parts, "-H", shellSingleQuote(k+": "+v))
		}
	}

	if bodyText := entry.DecodedRequestBody; bodyText != "" {
		parts = append(parts, "--data-raw", shellSingleQuote(bodyText))
	} else if len(entry.RequestBody) > 0 && !entry.RequestBinary && isPrintableUTF8(entry.RequestBody) {
		parts = append(parts, "--data-raw", shellSingleQuote(string(entry.RequestBody)))
	}
	return strings.Join(parts, " ")
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

type harArchive struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Timings         harTimings  `json:"timings"`
	Comment         string      `json:"comment,omitempty"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []harNameValue `json:"headers"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
	PostData    *harPostData   `json:"postData,omitempty"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type harTimings struct {
	Send    int64 `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int64 `json:"receive"`
}

// ExportHAR 将多条抓包记录序列化为标准 HAR 1.2 JSON，兼容 Chrome DevTools / Proxyman / Charles 导入。
func ExportHAR(entries []Entry, appVersion string) ([]byte, error) {
	harEntries := make([]harEntry, 0, len(entries))
	for _, e := range entries {
		scheme := cmp.Or(e.Scheme, "https")
		path := cmp.Or(e.Path, "/")
		httpVer := "HTTP/1.1"
		if e.ALPN == "h2" {
			httpVer = "HTTP/2.0"
		}
		started := time.UnixMilli(e.Timestamp).UTC().Format(time.RFC3339Nano)
		if e.Timestamp <= 0 {
			started = time.Now().UTC().Format(time.RFC3339Nano)
		}

		req := harRequest{
			Method:      cmp.Or(e.Method, http.MethodGet),
			URL:         fmt.Sprintf("%s://%s%s", scheme, e.Host, path),
			HTTPVersion: httpVer,
			Headers:     mapToHARHeaders(e.RequestHeaders),
			HeadersSize: -1,
			BodySize:    e.RequestBodySize,
		}
		if e.DecodedRequestBody != "" {
			req.PostData = &harPostData{
				MimeType: headerFirstValue(e.RequestHeaders, "Content-Type"),
				Text:     e.DecodedRequestBody,
			}
		} else if len(e.RequestBody) > 0 && isPrintableUTF8(e.RequestBody) {
			req.PostData = &harPostData{
				MimeType: headerFirstValue(e.RequestHeaders, "Content-Type"),
				Text:     string(e.RequestBody),
			}
		}

		mimeType := cmp.Or(e.ContentType, headerFirstValue(e.ResponseHeaders, "Content-Type"), "application/octet-stream")
		content := harContent{
			Size:     e.ResponseBodySize,
			MimeType: mimeType,
		}
		if e.DecodedResponseBody != "" {
			content.Text = e.DecodedResponseBody
		} else if len(e.ResponseBody) > 0 {
			if !e.ResponseBinary && isPrintableUTF8(e.ResponseBody) {
				content.Text = string(e.ResponseBody)
			} else {
				content.Text = base64.StdEncoding.EncodeToString(e.ResponseBody)
				content.Encoding = "base64"
			}
		}

		var commentParts []string
		if e.ProcessName != "" {
			commentParts = append(commentParts, "process="+e.ProcessName)
		}
		if e.ClientIP != "" {
			commentParts = append(commentParts, "client_ip="+e.ClientIP)
		}

		harEntries = append(harEntries, harEntry{
			StartedDateTime: started,
			Time:            e.DurationMs,
			Request:         req,
			Response: harResponse{
				Status:      e.Status,
				StatusText:  http.StatusText(e.Status),
				HTTPVersion: httpVer,
				Headers:     mapToHARHeaders(e.ResponseHeaders),
				Content:     content,
				HeadersSize: -1,
				BodySize:    e.ResponseBodySize,
			},
			Timings: harTimings{
				Send:    0,
				Wait:    e.DurationMs,
				Receive: 0,
			},
			Comment: strings.Join(commentParts, " "),
		})
	}

	archive := harArchive{
		Log: harLog{
			Version: "1.2",
			Creator: harCreator{
				Name:    "Kite",
				Version: cmp.Or(strings.TrimSpace(appVersion), "0.0.0"),
			},
			Entries: harEntries,
		},
	}
	encoded, err := json.MarshalIndent(archive, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal har: %w", err)
	}
	return encoded, nil
}

func mapToHARHeaders(headers map[string][]string) []harNameValue {
	if len(headers) == 0 {
		return []harNameValue{}
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]harNameValue, 0, len(headers))
	for _, k := range keys {
		for _, v := range headers[k] {
			out = append(out, harNameValue{Name: k, Value: v})
		}
	}
	return out
}
