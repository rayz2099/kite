package router

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"
)

//go:embed ui.html
var uiHTML []byte

// NewHTTPHandler 构建带 UUID Token 鉴权的 WebUI 与 REST 控制面路由。
func NewHTTPHandler(d *Daemon, apiToken string) http.Handler {
	token := strings.TrimSpace(apiToken)
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(uiHTML)
	})

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, d.Status())
	})
	apiMux.HandleFunc("GET /api/activity", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, d.Activity())
	})
	apiMux.HandleFunc("POST /api/mode", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.SetMode(req.Mode); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": req.Mode})
	})
	apiMux.HandleFunc("GET /api/policies", func(w http.ResponseWriter, _ *http.Request) {
		groups, err := d.Policies()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
	})
	apiMux.HandleFunc("POST /api/policies/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Group    string `json:"group"`
			Outbound string `json:"outbound"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.SelectOutbound(req.Group, req.Outbound); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	apiMux.HandleFunc("POST /api/policies/test", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Group string `json:"group"`
			URL   string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		delays, err := d.URLTestGroup(r.Context(), req.Group, req.URL)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"delays": delays})
	})
	apiMux.HandleFunc("POST /api/sub/update", func(w http.ResponseWriter, r *http.Request) {
		if err := d.UpdateSubscription(r.Context()); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, d.Status())
	})
	apiMux.HandleFunc("POST /api/tproxy", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.SetTProxyEnabled(r.Context(), req.Enabled); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, d.Status())
	})

	mux.Handle("/api/", authMiddleware(token, apiMux))
	return mux
}

func authMiddleware(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expected == "" {
			next.ServeHTTP(w, r)
			return
		}
		provided := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
		if provided == "" {
			provided = strings.TrimSpace(r.URL.Query().Get("token"))
		}
		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": ErrUnauthorized.Error()})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}
