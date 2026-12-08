package agent

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxMCPHTTPBodyBytes = 4 << 20

// HTTPServer 在本地环回地址（127.0.0.1）托管 Streamable HTTP MCP 服务端，供 Cursor、Codex 等通过 URL + Bearer Token 接入。
type HTTPServer struct {
	mu       sync.Mutex
	mcp      *MCPServer
	getToken func() string
	version  string

	srv      *http.Server
	listener net.Listener
	endpoint string
}

// NewHTTPServer 构建本地 HTTP MCP 服务器实例；getToken 实时读取当前生效的 Bearer 密钥以支持热轮换。
func NewHTTPServer(mcp *MCPServer, getToken func() string, version string) *HTTPServer {
	return &HTTPServer{
		mcp:      mcp,
		getToken: getToken,
		version:  version,
	}
}

// Start 在 127.0.0.1:<port> 启动本地 HTTP MCP 监听；若已在相同端口运行则幂等返回。
func (h *HTTPServer) Start(port int) error {
	if port < 1024 || port > 65535 {
		return ErrInvalidHTTPPort
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if h.srv != nil && h.listener != nil {
		if h.listener.Addr().String() == addr {
			return nil
		}
		h.stopLocked(context.Background())
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen local mcp http on %s: %w", addr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp", h.handleMCP)
	mux.HandleFunc("GET /healthz", h.handleHealthz)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	h.srv = srv
	h.listener = ln
	h.endpoint = fmt.Sprintf("http://%s/mcp", ln.Addr().String())

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Stop 优雅关闭本地 HTTP MCP 监听并释放端口。
func (h *HTTPServer) Stop(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopLocked(ctx)
}

func (h *HTTPServer) stopLocked(ctx context.Context) error {
	if h.srv == nil {
		return nil
	}
	shutCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := h.srv.Shutdown(shutCtx)
	h.srv = nil
	h.listener = nil
	h.endpoint = ""
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown local mcp http: %w", err)
	}
	return nil
}

// Running 返回本地 HTTP MCP 服务当前是否处于监听状态。
func (h *HTTPServer) Running() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.srv != nil
}

// Endpoint 返回当前监听的完整 /mcp URL；未启动时为空字符串。
func (h *HTTPServer) Endpoint() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.endpoint
}

func (h *HTTPServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "ok",
		"version": h.version,
	})
}

func (h *HTTPServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="kite-mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPHTTPBodyBytes+1))
	if err != nil {
		http.Error(w, fmt.Sprintf("read body: %v", err), http.StatusBadRequest)
		return
	}
	if len(body) > maxMCPHTTPBodyBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	respBytes, hasResp := h.mcp.HandleJSONRPC(r.Context(), body)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (h *HTTPServer) authorize(r *http.Request) bool {
	expected := ""
	if h.getToken != nil {
		expected = strings.TrimSpace(h.getToken())
	}
	if expected == "" {
		return true
	}
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return false
	}
	token := strings.TrimSpace(raw[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}
