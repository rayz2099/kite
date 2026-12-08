package app

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/rayz2099/kite/internal/subscription"
)

func TestKiteServiceAgentConfigLifecycleAndHTTP(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t, subscription.NewFetcher(nil))
	svc := h.svc
	t.Cleanup(func() {
		_ = svc.Close(context.Background())
	})
	ctx := context.Background()

	st, err := svc.GetAgentStatus(ctx)
	if err != nil {
		t.Fatalf("GetAgentStatus() error = %v", err)
	}
	if st.Config.HTTPEnabled || st.HTTPRunning || st.Config.AuthToken == "" {
		t.Fatalf("unexpected initial AgentStatus: %+v", st)
	}

	// Pick an unused ephemeral port then release it so HTTPServer.Start binds cleanly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	enabled := true
	readOnly := true
	updated, err := svc.UpdateAgentConfig(ctx, UpdateAgentConfigRequest{
		HTTPEnabled: &enabled,
		HTTPPort:    &port,
		ReadOnly:    &readOnly,
	})
	if err != nil {
		t.Fatalf("UpdateAgentConfig(enable) error = %v", err)
	}
	if !updated.HTTPRunning || !updated.Config.ReadOnly || !strings.Contains(updated.HTTPEndpoint, "/mcp") {
		t.Fatalf("expected HTTP running after enable: %+v", updated)
	}

	healthResp, err := http.Get(strings.TrimSuffix(updated.HTTPEndpoint, "/mcp") + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz error = %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", healthResp.StatusCode)
	}

	rotated, err := svc.RotateAgentToken(ctx)
	if err != nil || rotated.Config.AuthToken == updated.Config.AuthToken {
		t.Fatalf("RotateAgentToken() = (%+v, %v)", rotated, err)
	}

	disabled := false
	stopped, err := svc.UpdateAgentConfig(ctx, UpdateAgentConfigRequest{HTTPEnabled: &disabled})
	if err != nil || stopped.HTTPRunning {
		t.Fatalf("UpdateAgentConfig(disable) = (%+v, %v)", stopped, err)
	}
}
