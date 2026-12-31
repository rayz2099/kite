package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/rayz2099/kite/internal/router"
)

var version = "0.0.20"

func main() {
	// 路由器（如 GL-MT3600BE 481MB）无 Swap，未显式传环境变量时默认收紧 GC 目标以控制 RSS。
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(45 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(20)
	}

	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "kite-router: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	rest := args
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd = args[0]
		rest = args[1:]
	}

	switch cmd {
	case "version":
		fmt.Println(version)
		return nil
	case "cleanup":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = router.CleanupDNSRedirect(ctx)
		_ = router.CleanupTProxy(ctx)
		_ = router.CleanupRedirect(ctx)
		fmt.Println("cleaned")
		return nil
	case "serve":
		return runServe(rest)
	default:
		return fmt.Errorf("unknown subcommand %q (expected serve|cleanup|version)", cmd)
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/kite/router.json", "path to router config json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := router.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}

	lvl := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	daemon := router.NewDaemon(*cfgPath, cfg, version, logger)
	if err := daemon.Start(ctx); err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router.NewHTTPHandler(daemon, cfg.APIToken),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("kite-router listening", "addr", cfg.ListenAddr, "version", version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down kite-router")
	case err := <-errCh:
		if err != nil {
			_ = daemon.Stop(context.Background())
			return fmt.Errorf("http server: %w", err)
		}
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	return daemon.Stop(shutCtx)
}
