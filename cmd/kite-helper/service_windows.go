//go:build windows

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os/signal"
	"syscall"

	"golang.org/x/sys/windows/svc"

	"github.com/rayz2099/kite/internal/helper"
)

// kiteWindowsService 实现 Windows SCM 的 svc.Handler，确保服务启动后及时回报 Running 并响应 Stop/Shutdown。
type kiteWindowsService struct {
	cfg    helper.Config
	ctrl   helper.CoreController
	logger *slog.Logger
}

func (s *kiteWindowsService) Execute(_ []string, reqs <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const acceptedCmds = svc.AcceptStop | svc.AcceptShutdown

	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- helper.Run(ctx, s.cfg, s.ctrl, s.logger)
	}()

	status <- svc.Status{State: svc.Running, Accepts: acceptedCmds}

	for {
		select {
		case runErr := <-errCh:
			if runErr != nil {
				s.logger.Error("windows helper service exited with error", slog.Any("err", runErr))
				status <- svc.Status{State: svc.StopPending}
				return false, 1
			}
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		case req := <-reqs:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				if runErr := <-errCh; runErr != nil {
					s.logger.Error("windows helper service stop error", slog.Any("err", runErr))
					return false, 1
				}
				return false, 0
			default:
				s.logger.Warn("unexpected windows service control request", slog.Int("cmd", int(req.Cmd)))
			}
		}
	}
}

// runHelperProcess 自动识别是否由 Windows SCM 启动；若为服务进程则接入 svc.Run，否则按交互式进程运行。
func runHelperProcess(cfg helper.Config, ctrl helper.CoreController, logger *slog.Logger) error {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect windows service context: %w", err)
	}
	if inService {
		handler := &kiteWindowsService{
			cfg:    cfg,
			ctrl:   ctrl,
			logger: logger,
		}
		if err := svc.Run(helper.WindowsServiceName, handler); err != nil {
			return fmt.Errorf("run windows service %s: %w", helper.WindowsServiceName, err)
		}
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return helper.Run(ctx, cfg, ctrl, logger)
}
