//go:build darwin

package helper

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayz2099/kite/internal/ipc"
)

func TestLaunchDaemonPlist(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		binaryPath   string
		socketAddr   string
		wantErr      bool
		wantContains []string
	}{
		{
			name:       "StableInstalledBinaryAndDefaultSocket",
			binaryPath: InstalledBinaryPath,
			socketAddr: "",
			wantContains: []string{
				"<string>" + LaunchDaemonLabel + "</string>",
				"<key>WorkingDirectory</key>",
				"<string>/Library/Application Support/top.linran.kite</string>",
				"<string>/Library/Application Support/top.linran.kite/kite-helper</string>",
				"<string>helper</string>",
				"<string>--socket</string>",
				"<string>" + ipc.DefaultEndpoint + "</string>",
				"<key>RunAtLoad</key>",
				"<key>KeepAlive</key>",
			},
		},
		{
			name:       "CustomSocketAndXMLEscape",
			binaryPath: "/Applications/Kite & Co.app/Contents/Resources/kite-helper",
			socketAddr: "/var/run/custom-kite.sock",
			wantContains: []string{
				"<string>/Applications/Kite &amp; Co.app/Contents/Resources/kite-helper</string>",
				"<string>/var/run/custom-kite.sock</string>",
			},
		},
		{
			name:       "EmptyBinaryPath",
			binaryPath: "",
			wantErr:    true,
		},
		{
			name:       "RelativeBinaryPath",
			binaryPath: "bin/kite-helper",
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data, err := LaunchDaemonPlist(tc.binaryPath, tc.socketAddr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("LaunchDaemonPlist() unexpected error: %v", err)
			}

			text := string(data)
			for _, sub := range tc.wantContains {
				if !strings.Contains(text, sub) {
					t.Errorf("plist missing %q\nfull plist:\n%s", sub, text)
				}
			}

			dec := xml.NewDecoder(bytes.NewReader(data))
			for {
				if _, xmlErr := dec.Token(); xmlErr != nil {
					if xmlErr == io.EOF {
						break
					}
					t.Fatalf("generated plist is not valid XML: %v", xmlErr)
				}
			}
		})
	}
}

func TestBuildInstallShellCommand(t *testing.T) {
	t.Parallel()

	src := "/Users/dev/kite/.mygo/dev/darwin-arm64/Kite Dev.app/Contents/Resources/kite-helper"
	tmpPlist := "/var/folders/tmp/kite-helper-123.plist"

	cmd := buildInstallShellCommand(src, tmpPlist)

	wantSubstrings := []string{
		"install -d -m 0755 -o root -g wheel '/Library/Application Support/top.linran.kite'",
		"install -m 0755 -o root -g wheel '" + src + "' '/Library/Application Support/top.linran.kite/kite-helper'",
		"install -m 0644 -o root -g wheel '" + tmpPlist + "' '/Library/LaunchDaemons/top.linran.kite.helper.plist'",
		"(launchctl bootout system/top.linran.kite.helper 2>/dev/null || true)",
		"launchctl bootstrap system '/Library/LaunchDaemons/top.linran.kite.helper.plist'",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(cmd, want) {
			t.Errorf("install shell command missing %q\ngot: %s", want, cmd)
		}
	}
}

func TestInstallValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		binaryPath string
	}{
		{name: "EmptyPath", binaryPath: ""},
		{name: "RelativePath", binaryPath: "build/kite-helper"},
		{name: "MissingFile", binaryPath: "/nonexistent/path/kite-helper"},
		{name: "DirectoryPath", binaryPath: t.TempDir()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := Install(context.Background(), tc.binaryPath); err == nil {
				t.Fatalf("Install(%q) expected error, got nil", tc.binaryPath)
			}
		})
	}
}

func TestWriteTempPlistCreatesMissingTempDir(t *testing.T) {
	missingTmp := filepath.Join(t.TempDir(), "kite-update-deleted")
	t.Setenv("TMPDIR", missingTmp)

	payload := []byte("<plist version=\"1.0\"><dict/></plist>\n")
	tmpPath, err := writeTempPlist(payload)
	if err != nil {
		t.Fatalf("writeTempPlist() with missing TMPDIR failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(tmpPath)
	})

	got, err := os.ReadFile(tmpPath)
	if err != nil {
		t.Fatalf("read temp plist: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("temp plist content mismatch: got %q, want %q", got, payload)
	}
}
