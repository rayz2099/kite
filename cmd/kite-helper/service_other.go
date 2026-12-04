//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os/signal"
	"syscall"

	"github.com/rayz2099/kite/internal/helper"
)

// runHelperProcess 在非 Windows 平台以信号驱动的方式运行 Helper 守护进程。
func runHelperProcess(cfg helper.Config, ctrl helper.CoreController, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return helper.Run(ctx, cfg, ctrl, logger)
}
