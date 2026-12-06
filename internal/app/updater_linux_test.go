//go:build linux

package app

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestLinuxInstallerArgs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		path    string
		want    []string
		wantErr bool
	}{
		{
			name: "rpm package uses disable-internal-agent",
			path: "/tmp/kite-update-1/kite-v0.0.5-linux-amd64.rpm",
			want: []string{"--disable-internal-agent", "rpm", "-Uvh", "--replacepkgs", "/tmp/kite-update-1/kite-v0.0.5-linux-amd64.rpm"},
		},
		{
			name: "deb package uses disable-internal-agent",
			path: "/tmp/kite-update-2/kite_0.0.5_amd64.deb",
			want: []string{"--disable-internal-agent", "dpkg", "-i", "/tmp/kite-update-2/kite_0.0.5_amd64.deb"},
		},
		{
			name:    "unsupported extension",
			path:    "/tmp/kite-update-3/kite.tar.gz",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := linuxInstallerArgs(tc.path)
			if tc.wantErr {
				if !errors.Is(err, ErrUnsupportedOS) {
					t.Fatalf("expected ErrUnsupportedOS, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("linuxInstallerArgs(%q) = %#v, want %#v", tc.path, got, tc.want)
			}
		})
	}
}

func TestLinuxRelaunchScriptPreserveTMPDIRAndSyntax(t *testing.T) {
	t.Parallel()

	// 禁止在脚本内给 TMPDIR 赋值，避免覆盖环境变量后工作目录被删除引发子进程临时目录失效。
	if strings.Contains(linuxRelaunchScript, "TMPDIR=") {
		t.Fatalf("linuxRelaunchScript must not assign TMPDIR:\n%s", linuxRelaunchScript)
	}
	for _, want := range []string{
		`WORK_DIR="$3"`,
		`rm -rf "$WORK_DIR"`,
		`cd /`,
		`unset TMPDIR`,
		`nohup "$BIN"`,
	} {
		if !strings.Contains(linuxRelaunchScript, want) {
			t.Errorf("linuxRelaunchScript missing %q", want)
		}
	}

	cmd := exec.Command("/bin/sh", "-n", "-c", linuxRelaunchScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("/bin/sh -n failed: %v\n%s", err, string(out))
	}
}
