package helper_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rayz2099/kite/internal/helper"
	"github.com/rayz2099/kite/internal/ipc"
)

type fakeCoreController struct {
	mu        sync.Mutex
	running   bool
	mode      string
	profileID string
	stopCalls int
	policies  []ipc.PolicyGroup
	delays     map[string]uint16
	activity   ipc.ActivityResponse
	routeMatch ipc.RouteMatchResponse
	err        error
}

var _ helper.CoreController = (*fakeCoreController)(nil)

func (f *fakeCoreController) Status(_ context.Context) (ipc.StatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return ipc.StatusResponse{}, f.err
	}
	return ipc.StatusResponse{
		Running:       f.running,
		Mode:          f.mode,
		Modes:         []string{"Rule", "Global", "Direct"},
		TUNEnabled:    f.running,
		ActiveProfile: f.profileID,
	}, nil
}

func (f *fakeCoreController) Start(_ context.Context, profileID string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.running = true
	f.profileID = profileID
	return nil
}

func (f *fakeCoreController) Stop(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	f.running = false
	return f.err
}

func (f *fakeCoreController) Reload(_ context.Context, profileID string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.profileID = profileID
	return nil
}

func (f *fakeCoreController) Validate(_ context.Context, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *fakeCoreController) SetMode(_ context.Context, mode string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.mode = mode
	return nil
}

func (f *fakeCoreController) Policies(_ context.Context) ([]ipc.PolicyGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.policies, nil
}

func (f *fakeCoreController) SelectOutbound(_ context.Context, group, outbound string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	for i := range f.policies {
		if f.policies[i].Tag == group {
			f.policies[i].Now = outbound
		}
	}
	return nil
}

func (f *fakeCoreController) URLTest(_ context.Context, _, _, _ string) (map[string]uint16, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.delays, nil
}

func (f *fakeCoreController) Activity(_ context.Context) (ipc.ActivityResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return ipc.ActivityResponse{}, f.err
	}
	resp := f.activity
	resp.Running = f.running
	return resp, nil
}

func (f *fakeCoreController) MatchRoute(
	_ context.Context,
	target string,
	port uint16,
	network string,
) (ipc.RouteMatchResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return ipc.RouteMatchResponse{}, f.err
	}
	resp := f.routeMatch
	resp.Target = target
	if port != 0 {
		resp.Port = port
	}
	if network != "" {
		resp.Network = network
	}
	return resp, nil
}

func tempHelperSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kite-helper-*")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return filepath.Join(dir, "h.sock")
}

func TestNewServiceAndRunNilController(t *testing.T) {
	t.Parallel()

	if _, err := helper.NewService("1.0.0", nil); !errors.Is(err, helper.ErrNilController) {
		t.Fatalf("NewService(nil) = %v, want ErrNilController", err)
	}

	err := helper.Run(context.Background(), helper.Config{Version: "1.0.0"}, nil, nil)
	if !errors.Is(err, helper.ErrNilController) {
		t.Fatalf("Run(nil) = %v, want ErrNilController", err)
	}
}

func TestServiceValidation(t *testing.T) {
	t.Parallel()

	ctrl := &fakeCoreController{}
	svc, err := helper.NewService("0.1.0", ctrl)
	if err != nil {
		t.Fatalf("NewService() unexpected error: %v", err)
	}

	cases := []struct {
		name string
		call func(context.Context) error
	}{
		{
			name: "StartEmptyConfig",
			call: func(ctx context.Context) error {
				return svc.StartCore(ctx, ipc.StartRequest{ProfileID: "p1"})
			},
		},
		{
			name: "ReloadEmptyConfig",
			call: func(ctx context.Context) error {
				return svc.ReloadCore(ctx, ipc.StartRequest{ProfileID: "p1"})
			},
		},
		{
			name: "ValidateEmptyConfig",
			call: func(ctx context.Context) error {
				return svc.ValidateCore(ctx, ipc.ValidateRequest{})
			},
		},
		{
			name: "SetModeEmpty",
			call: func(ctx context.Context) error {
				return svc.SetMode(ctx, ipc.ModeRequest{})
			},
		},
		{
			name: "SelectMissingOutbound",
			call: func(ctx context.Context) error {
				return svc.SelectOutbound(ctx, ipc.SelectRequest{Group: "Proxy"})
			},
		},
		{
			name: "URLTestMissingTarget",
			call: func(ctx context.Context) error {
				_, testErr := svc.URLTest(ctx, ipc.URLTestRequest{})
				return testErr
			},
		},
		{
			name: "MatchRouteMissingTarget",
			call: func(ctx context.Context) error {
				_, matchErr := svc.MatchRoute(ctx, ipc.RouteMatchRequest{Target: "   "})
				return matchErr
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.call(context.Background()); !errors.Is(err, ipc.ErrInvalidRequest) {
				t.Fatalf("got err=%v, want ipc.ErrInvalidRequest", err)
			}
		})
	}
}

func TestRunLifecycleAndShutdownStopsCore(t *testing.T) {
	t.Parallel()

	sock := tempHelperSocket(t)
	ctrl := &fakeCoreController{
		mode: "Rule",
		policies: []ipc.PolicyGroup{
			{Tag: "Proxy", Type: "selector", Now: "HK-01", All: []string{"HK-01", "SG-01"}},
		},
		delays: map[string]uint16{"HK-01": 35, "SG-01": 50},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cfg := helper.Config{
		SocketAddr: sock,
		Version:    "0.2.0-test",
	}
	runDone := make(chan error, 1)
	go func() {
		runDone <- helper.Run(ctx, cfg, ctrl, nil)
	}()

	client := ipc.NewClient(sock)
	defer client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("helper server did not start in time")
		}
		time.Sleep(15 * time.Millisecond)
	}

	reqCtx := context.Background()
	health, err := client.Health(reqCtx)
	if err != nil {
		t.Fatalf("Health() failed: %v", err)
	}
	if health.Version != cfg.Version || health.PID != os.Getpid() {
		t.Fatalf("unexpected health response: %+v", health)
	}

	startReq := ipc.StartRequest{ProfileID: "prof-a", ConfigJSON: []byte(`{"inbounds":[]}`)}
	if err := client.StartCore(reqCtx, startReq); err != nil {
		t.Fatalf("StartCore() failed: %v", err)
	}

	if err := client.SetMode(reqCtx, ipc.ModeRequest{Mode: "Global"}); err != nil {
		t.Fatalf("SetMode() failed: %v", err)
	}

	status, err := client.Status(reqCtx)
	if err != nil {
		t.Fatalf("Status() failed: %v", err)
	}
	if !status.Running || status.Mode != "Global" || status.ActiveProfile != "prof-a" {
		t.Fatalf("unexpected status: %+v", status)
	}

	if err := client.SelectOutbound(reqCtx, ipc.SelectRequest{Group: "Proxy", Outbound: "SG-01"}); err != nil {
		t.Fatalf("SelectOutbound() failed: %v", err)
	}

	urlResp, err := client.URLTest(reqCtx, ipc.URLTestRequest{Group: "Proxy"})
	if err != nil {
		t.Fatalf("URLTest() failed: %v", err)
	}
	if !reflect.DeepEqual(urlResp.Delays, ctrl.delays) {
		t.Fatalf("URLTest() delays = %v, want %v", urlResp.Delays, ctrl.delays)
	}

	actResp, err := client.Activity(reqCtx)
	if err != nil {
		t.Fatalf("Activity() failed: %v", err)
	}
	if !actResp.Running {
		t.Fatalf("Activity().Running = false, want true")
	}

	matchResp, err := client.MatchRoute(reqCtx, ipc.RouteMatchRequest{
		Target:  "example.com",
		Port:    443,
		Network: "tcp",
	})
	if err != nil {
		t.Fatalf("MatchRoute() failed: %v", err)
	}
	if matchResp.Target != "example.com" || matchResp.Port != 443 || matchResp.Network != "tcp" {
		t.Fatalf("unexpected MatchRoute() response: %+v", matchResp)
	}

	cancel()
	select {
	case runErr := <-runDone:
		if runErr != nil {
			t.Fatalf("Run() returned error on cancel: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Run() did not finish after ctx cancel")
	}

	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	if ctrl.stopCalls != 1 {
		t.Fatalf("ctrl.Stop called %d times, want 1", ctrl.stopCalls)
	}
	if ctrl.running {
		t.Fatalf("expected core to be stopped on helper shutdown")
	}
}
