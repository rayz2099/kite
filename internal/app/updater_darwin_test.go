//go:build darwin

package app

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDarwinInstallScriptsPreserveTMPDIR(t *testing.T) {
	t.Parallel()

	scripts := []struct {
		name   string
		script string
	}{
		{name: "direct", script: darwinDirectInstallScript},
		{name: "admin", script: darwinAdminInstallScript},
	}

	for _, tc := range scripts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// 脚本绝不能给 TMPDIR 赋值，否则在 POSIX sh 中会直接覆写已导出的 TMPDIR 环境变量，
			// 导致 rm -rf 清理工作目录后 open -n 拉起的新进程继承已删除的 TMPDIR。
			if strings.Contains(tc.script, "TMPDIR=") {
				t.Fatalf("%s script must not assign TMPDIR:\n%s", tc.name, tc.script)
			}
			for _, want := range []string{
				`WORK_DIR="$4"`,
				`rm -rf "$WORK_DIR"`,
				`cd /`,
				`unset TMPDIR`,
				`open -n "$TARGET"`,
			} {
				if !strings.Contains(tc.script, want) {
					t.Errorf("%s script missing %q", tc.name, want)
				}
			}

			// 校验脚本在 /bin/sh 下语法合法。
			cmd := exec.Command("/bin/sh", "-n", "-c", tc.script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("/bin/sh -n failed for %s script: %v\n%s", tc.name, err, string(out))
			}
		})
	}
}
