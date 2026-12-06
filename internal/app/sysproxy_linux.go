//go:build linux

package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	kdeProxyConfigFile = "kioslaverc"
	kdeProxyGroup      = "Proxy Settings"
	kdeNoProxyFor      = "localhost,127.0.0.1,::1"
	gnomeIgnoreHosts   = "['localhost', '127.0.0.0/8', '::1']"
)

// ErrUnsupportedLinuxDesktop 表示当前 Linux 桌面会话缺少 KDE/GNOME 系统代理配置工具。
var ErrUnsupportedLinuxDesktop = errors.New("app: no supported linux desktop proxy tool found")

type linuxProxyEnv struct {
	getenv   func(string) string
	lookPath func(string) (string, error)
	runCmd   func(ctx context.Context, name string, args ...string) error
}

func defaultLinuxProxyEnv() linuxProxyEnv {
	return linuxProxyEnv{
		getenv:   os.Getenv,
		lookPath: exec.LookPath,
		runCmd:   runLinuxProxyCommand,
	}
}

func runLinuxProxyCommand(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), msg, err)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func newDefaultSystemProxyController() SystemProxyController {
	return systemProxyControllerFunc(applySystemProxy)
}

// applySystemProxy 在非特权 Linux 桌面会话中写入 KDE Plasma 或 GNOME 的系统代理设置。
func applySystemProxy(ctx context.Context, enabled bool, host string, port int) error {
	return applyLinuxSystemProxy(ctx, defaultLinuxProxyEnv(), enabled, host, port)
}

func applyLinuxSystemProxy(ctx context.Context, env linuxProxyEnv, enabled bool, host string, port int) error {
	if enabled {
		if strings.TrimSpace(host) == "" || port <= 0 {
			return fmt.Errorf("apply linux system proxy: invalid endpoint %q:%d", host, port)
		}
	}

	desktop := strings.ToUpper(env.getenv("XDG_CURRENT_DESKTOP"))
	kdeBin := findFirstBinary(env.lookPath, "kwriteconfig6", "kwriteconfig5")
	if strings.Contains(desktop, "KDE") || kdeBin != "" {
		if kdeBin == "" {
			return fmt.Errorf("apply kde system proxy: %w", ErrUnsupportedLinuxDesktop)
		}
		return applyKDESystemProxy(ctx, env, kdeBin, enabled, host, port)
	}

	gsettingsBin := findFirstBinary(env.lookPath, "gsettings")
	if gsettingsBin != "" {
		return applyGNOMESystemProxy(ctx, env, gsettingsBin, enabled, host, port)
	}

	return fmt.Errorf("apply linux system proxy: %w", ErrUnsupportedLinuxDesktop)
}

func applyKDESystemProxy(
	ctx context.Context,
	env linuxProxyEnv,
	kwriteBin string,
	enabled bool,
	host string,
	port int,
) error {
	writeKey := func(key, val string) error {
		return env.runCmd(ctx, kwriteBin, "--file", kdeProxyConfigFile, "--group", kdeProxyGroup, "--key", key, val)
	}

	if enabled {
		hostPort := net.JoinHostPort(host, strconv.Itoa(port))
		httpURL := "http://" + hostPort
		socksURL := "socks://" + hostPort
		entries := []struct {
			key string
			val string
		}{
			{key: "ProxyType", val: "1"},
			{key: "httpProxy", val: httpURL},
			{key: "httpsProxy", val: httpURL},
			{key: "socksProxy", val: socksURL},
			{key: "NoProxyFor", val: kdeNoProxyFor},
		}
		for _, entry := range entries {
			if err := writeKey(entry.key, entry.val); err != nil {
				return fmt.Errorf("write kde proxy %s: %w", entry.key, err)
			}
		}
	} else {
		if err := writeKey("ProxyType", "0"); err != nil {
			return fmt.Errorf("disable kde proxy: %w", err)
		}
	}

	// 广播 KIO Scheduler 重载信号，使 KDE 应用立即感知 kioslaverc 变更。
	if dbusSend := findFirstBinary(env.lookPath, "dbus-send"); dbusSend != "" {
		if err := env.runCmd(
			ctx,
			dbusSend,
			"--type=signal",
			"/KIO/Scheduler",
			"org.kde.KIO.Scheduler.reparseSlaveConfiguration",
			"string:",
		); err != nil {
			return fmt.Errorf("notify kde kio scheduler: %w", err)
		}
		return nil
	}
	if qdbus := findFirstBinary(env.lookPath, "qdbus6", "qdbus"); qdbus != "" {
		if err := env.runCmd(
			ctx,
			qdbus,
			"org.kde.klauncher5",
			"/KIO/Scheduler",
			"org.kde.KIO.Scheduler.reparseSlaveConfiguration",
			"",
		); err != nil {
			return fmt.Errorf("notify kde kio scheduler via qdbus: %w", err)
		}
	}
	return nil
}

func applyGNOMESystemProxy(
	ctx context.Context,
	env linuxProxyEnv,
	gsettingsBin string,
	enabled bool,
	host string,
	port int,
) error {
	setVal := func(schema, key, val string) error {
		return env.runCmd(ctx, gsettingsBin, "set", schema, key, val)
	}

	if !enabled {
		if err := setVal("org.gnome.system.proxy", "mode", "none"); err != nil {
			return fmt.Errorf("disable gnome proxy: %w", err)
		}
		return nil
	}

	portStr := strconv.Itoa(port)
	entries := []struct {
		schema string
		key    string
		val    string
	}{
		{schema: "org.gnome.system.proxy", key: "mode", val: "manual"},
		{schema: "org.gnome.system.proxy.http", key: "host", val: host},
		{schema: "org.gnome.system.proxy.http", key: "port", val: portStr},
		{schema: "org.gnome.system.proxy.https", key: "host", val: host},
		{schema: "org.gnome.system.proxy.https", key: "port", val: portStr},
		{schema: "org.gnome.system.proxy.socks", key: "host", val: host},
		{schema: "org.gnome.system.proxy.socks", key: "port", val: portStr},
		{schema: "org.gnome.system.proxy", key: "ignore-hosts", val: gnomeIgnoreHosts},
	}
	for _, entry := range entries {
		if err := setVal(entry.schema, entry.key, entry.val); err != nil {
			return fmt.Errorf("write gnome proxy %s.%s: %w", entry.schema, entry.key, err)
		}
	}
	return nil
}

func findFirstBinary(lookPath func(string) (string, error), names ...string) string {
	for _, name := range names {
		if path, err := lookPath(name); err == nil && path != "" {
			return path
		}
	}
	return ""
}
