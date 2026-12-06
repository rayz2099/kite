package helper

import (
	"strings"
	"testing"
)

func TestSystemdUnit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		binaryPath   string
		socketAddr   string
		wantErr      bool
		wantContains []string
	}{
		{
			name:       "DefaultInstalledBinaryAndSocket",
			binaryPath: LinuxInstalledBinaryPath,
			socketAddr: "",
			wantContains: []string{
				"[Unit]",
				"[Service]",
				"WorkingDirectory=/var/lib/kite",
				"ExecStart=/usr/local/bin/kite-helper --socket /var/run/kite-helper.sock",
				"Restart=on-failure",
				"[Install]",
				"WantedBy=multi-user.target",
			},
		},
		{
			name:       "CustomSocketAndQuotedPathWithSpaces",
			binaryPath: "/opt/Kite App/kite-helper",
			socketAddr: "/run/kite/custom.sock",
			wantContains: []string{
				`ExecStart="/opt/Kite App/kite-helper" --socket /run/kite/custom.sock`,
			},
		},
		{
			name:       "EmptyBinaryPath",
			binaryPath: "",
			wantErr:    true,
		},
		{
			name:       "RelativeBinaryPath",
			binaryPath: "build/kite-helper",
			wantErr:    true,
		},
		{
			name:       "NewlineInBinaryPathRejected",
			binaryPath: "/usr/local/bin/kite-helper\nExecStartPost=/bin/false",
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data, err := SystemdUnit(tc.binaryPath, tc.socketAddr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("SystemdUnit() unexpected error: %v", err)
			}

			text := string(data)
			for _, sub := range tc.wantContains {
				if !strings.Contains(text, sub) {
					t.Errorf("unit missing %q\nfull unit:\n%s", sub, text)
				}
			}
		})
	}
}

func TestBuildLinuxInstallShellCommand(t *testing.T) {
	t.Parallel()

	src := "/home/dev/kite/.mygo/dev/linux-amd64/kite-helper"
	tmpUnit := "/tmp/kite-helper-123.service"

	cmd := buildLinuxInstallShellCommand(src, tmpUnit)

	wantSubstrings := []string{
		"install -d -m 0755 -o root -g root '/usr/local/bin' '/var/lib/kite' '/var/log/kite'",
		"(systemctl stop kite-helper.service 2>/dev/null || true)",
		"install -m 0755 -o root -g root '" + src + "' '/usr/local/bin/kite-helper'",
		"install -m 0644 -o root -g root '" + tmpUnit + "' '/etc/systemd/system/kite-helper.service'",
		"systemctl daemon-reload",
		"systemctl enable --now kite-helper.service",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(cmd, want) {
			t.Errorf("install shell command missing %q\ngot: %s", want, cmd)
		}
	}
}

func TestBuildLinuxUninstallShellCommand(t *testing.T) {
	t.Parallel()

	cmd := buildLinuxUninstallShellCommand()

	wantSubstrings := []string{
		"(systemctl disable --now kite-helper.service 2>/dev/null || true)",
		"rm -f '/etc/systemd/system/kite-helper.service' '/usr/local/bin/kite-helper' '/var/run/kite-helper.sock'",
		"systemctl daemon-reload",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(cmd, want) {
			t.Errorf("uninstall shell command missing %q\ngot: %s", want, cmd)
		}
	}
}
