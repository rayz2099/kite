package ipc

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	maxRequestBodyBytes = 16 << 20 // 16 MiB，足以容纳大型 Profile 配置同时防止内存耗尽。
	readHeaderTimeout   = 10 * time.Second
	// writeTimeout 预留充足响应时间，避免 Core 冷启动拉取远端 rule_set 时触发服务端写超时。
	writeTimeout    = 120 * time.Second
	shutdownTimeout = 5 * time.Second
)

// Server 承载 Helper 本地 HTTP-over-IPC 控制面，屏蔽底层 Socket/Pipe 差异并负责优雅退出。
type Server struct {
	addr    string
	handler Handler
	logger  *slog.Logger
	mux     *http.ServeMux
}

// NewServer 构造绑定到指定本地端点的 IPC 服务端；未传入 addr 时默认使用平台标准端点。
func NewServer(addr string, handler Handler, logger *slog.Logger) *Server {
	resolvedAddr := cmp.Or(addr, DefaultEndpoint)
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	s := &Server{
		addr:    resolvedAddr,
		handler: handler,
		logger:  logger,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET "+PathHealth, s.handleHealth)
	s.mux.HandleFunc("GET "+PathStatus, s.handleStatus)
	s.mux.HandleFunc("POST "+PathCoreStart, s.handleCoreStart)
	s.mux.HandleFunc("POST "+PathCoreStop, s.handleCoreStop)
	s.mux.HandleFunc("POST "+PathCoreReload, s.handleCoreReload)
	s.mux.HandleFunc("POST "+PathCoreValidate, s.handleCoreValidate)
	s.mux.HandleFunc("PUT "+PathMode, s.handleSetMode)
	s.mux.HandleFunc("GET "+PathPolicies, s.handlePolicies)
	s.mux.HandleFunc("PUT "+PathPoliciesSelect, s.handleSelectOutbound)
	s.mux.HandleFunc("POST "+PathPoliciesTest, s.handleURLTest)
	s.mux.HandleFunc("GET "+PathActivity, s.handleActivity)
	s.mux.HandleFunc("POST "+PathRouteMatch, s.handleRouteMatch)
	s.registerMITMRoutes()
}

// Serve 监听本地端点并处理控制请求，在 ctx 取消时执行有界优雅关机。
func (s *Server) Serve(ctx context.Context) error {
	if s.handler == nil {
		return errors.New("serve ipc: nil handler")
	}

	ln, err := Listen(s.addr)
	if err != nil {
		return fmt.Errorf("serve ipc: %w", err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener 在已有监听器上运行控制面，便于测试注入或复用外部监听器。
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	if s.handler == nil {
		return errors.New("serve ipc: nil handler")
	}

	httpSrv := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: readHeaderTimeout,
		WriteTimeout:      writeTimeout,
		MaxHeaderBytes:    1 << 20,
		BaseContext: func(_ net.Listener) context.Context {
			return ctx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve ipc: %w", err)
	case <-ctx.Done():
		baseCtx := context.WithoutCancel(ctx)
		shutdownCtx, cancel := context.WithTimeout(baseCtx, shutdownTimeout)
		defer cancel()

		shutdownErr := httpSrv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if shutdownErr != nil {
			return fmt.Errorf("shutdown ipc: %w", shutdownErr)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return fmt.Errorf("serve ipc: %w", serveErr)
		}
		return nil
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp, err := s.handler.Health(ctx)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp, err := s.handler.Status(ctx)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req StartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.StartCore(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCoreStop(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.handler.StopCore(ctx); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCoreReload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req StartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.ReloadCore(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCoreValidate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req ValidateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.ValidateCore(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetMode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req ModeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.SetMode(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	groups, err := s.handler.Policies(ctx)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if groups == nil {
		groups = []PolicyGroup{}
	}
	s.writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleSelectOutbound(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req SelectRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if err := s.handler.SelectOutbound(ctx, req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleURLTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req URLTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	resp, err := s.handler.URLTest(ctx, req)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp, err := s.handler.Activity(ctx)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if resp.Connections == nil {
		resp.Connections = []ConnectionSummary{}
	}
	if resp.RecentConnections == nil {
		resp.RecentConnections = []ConnectionSummary{}
	}
	if resp.ByClient == nil {
		resp.ByClient = []TrafficBucket{}
	}
	if resp.ByDomain == nil {
		resp.ByDomain = []TrafficBucket{}
	}
	if resp.ByPolicy == nil {
		resp.ByPolicy = []TrafficBucket{}
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRouteMatch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req RouteMatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.writeError(ctx, w, err)
		return
	}
	resp, err := s.handler.MatchRoute(ctx, req)
	if err != nil {
		s.writeError(ctx, w, err)
		return
	}
	if resp.Chain == nil {
		resp.Chain = []string{}
	}
	if resp.ResolvedIPs == nil {
		resp.ResolvedIPs = []string{}
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected trailing payload", ErrInvalidRequest)
	}
	return nil
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		s.logger.Error("marshal ipc response", slog.Any("err", err))
		http.Error(w, "internal serialization error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) writeError(ctx context.Context, w http.ResponseWriter, err error) {
	status, msg := mapErrorToStatus(err)
	if status >= http.StatusInternalServerError {
		s.logger.ErrorContext(ctx, "ipc request error", slog.Int("status", status), slog.Any("err", err))
	}
	s.writeJSON(w, status, errorResponse{Error: msg})
}

func mapErrorToStatus(err error) (int, string) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode, apiErr.Message
	}
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, ErrUnauthorized):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, ErrNotRunning), errors.Is(err, ErrConflict):
		return http.StatusConflict, err.Error()
	default:
		return http.StatusInternalServerError, err.Error()
	}
}
