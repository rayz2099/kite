//go:build linux

package app

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestApplyLinuxSystemProxy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		desktop  string
		bins     map[string]string
		enabled  bool
		host     string
		port     int
		wantCmds []string
		wantErr  error
	}{
		{
			name:    "kde enable with kwriteconfig6 and dbus-send",
			desktop: "KDE",
			bins: map[string]string{
				"kwriteconfig6": "/usr/bin/kwriteconfig6",
				"dbus-send":     "/usr/bin/dbus-send",
			},
			enabled: true,
			host:    "127.0.0.1",
			port:    1088,
			wantCmds: []string{
				"/usr/bin/kwriteconfig6 --file kioslaverc --group Proxy Settings --key ProxyType 1",
				"/usr/bin/kwriteconfig6 --file kioslaverc --group Proxy Settings --key httpProxy http://127.0.0.1:1088",
				"/usr/bin/kwriteconfig6 --file kioslaverc --group Proxy Settings --key httpsProxy http://127.0.0.1:1088",
				"/usr/bin/kwriteconfig6 --file kioslaverc --group Proxy Settings --key socksProxy socks://127.0.0.1:1088",
				"/usr/bin/kwriteconfig6 --file kioslaverc --group Proxy Settings --key NoProxyFor localhost,127.0.0.1,::1",
				"/usr/bin/dbus-send --type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:",
			},
		},
		{
			name:    "kde disable with kwriteconfig5 and qdbus6",
			desktop: "plasma:KDE",
			bins: map[string]string{
				"kwriteconfig5": "/usr/bin/kwriteconfig5",
				"qdbus6":        "/usr/bin/qdbus6",
			},
			enabled: false,
			host:    "127.0.0.1",
			port:    1088,
			wantCmds: []string{
				"/usr/bin/kwriteconfig5 --file kioslaverc --group Proxy Settings --key ProxyType 0",
				"/usr/bin/qdbus6 org.kde.klauncher5 /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration ",
			},
		},
		{
			name:    "gnome enable with gsettings",
			desktop: "GNOME",
			bins: map[string]string{
				"gsettings": "/usr/bin/gsettings",
			},
			enabled: true,
			host:    "127.0.0.1",
			port:    7890,
			wantCmds: []string{
				"/usr/bin/gsettings set org.gnome.system.proxy mode manual",
				"/usr/bin/gsettings set org.gnome.system.proxy.http host 127.0.0.1",
				"/usr/bin/gsettings set org.gnome.system.proxy.http port 7890",
				"/usr/bin/gsettings set org.gnome.system.proxy.https host 127.0.0.1",
				"/usr/bin/gsettings set org.gnome.system.proxy.https port 7890",
				"/usr/bin/gsettings set org.gnome.system.proxy.socks host 127.0.0.1",
				"/usr/bin/gsettings set org.gnome.system.proxy.socks port 7890",
				"/usr/bin/gsettings set org.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.0/8', '::1']",
			},
		},
		{
			name:    "gnome disable with gsettings",
			desktop: "GNOME",
			bins: map[string]string{
				"gsettings": "/usr/bin/gsettings",
			},
			enabled: false,
			host:    "127.0.0.1",
			port:    7890,
			wantCmds: []string{
				"/usr/bin/gsettings set org.gnome.system.proxy mode none",
			},
		},
		{
			name:    "unsupported desktop without tools returns error",
			desktop: "Hyprland",
			bins:    map[string]string{},
			enabled: true,
			host:    "127.0.0.1",
			port:    1088,
			wantErr: ErrUnsupportedLinuxDesktop,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotCmds []string
			env := linuxProxyEnv{
				getenv: func(key string) string {
					if key == "XDG_CURRENT_DESKTOP" {
						return tc.desktop
					}
					return ""
				},
				lookPath: func(name string) (string, error) {
					if p, ok := tc.bins[name]; ok {
						return p, nil
					}
					return "", exec.ErrNotFound
				},
				runCmd: func(_ context.Context, name string, args ...string) error {
					gotCmds = append(gotCmds, name+" "+strings.Join(args, " "))
					return nil
				},
			}

			err := applyLinuxSystemProxy(context.Background(), env, tc.enabled, tc.host, tc.port)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(gotCmds) != len(tc.wantCmds) {
				t.Fatalf("cmd count = %d, want %d\ngot:  %v\nwant: %v", len(gotCmds), len(tc.wantCmds), gotCmds, tc.wantCmds)
			}
			for i := range tc.wantCmds {
				if gotCmds[i] != tc.wantCmds[i] {
					t.Fatalf("cmd[%d] = %q, want %q", i, gotCmds[i], tc.wantCmds[i])
				}
			}
		})
	}
}
