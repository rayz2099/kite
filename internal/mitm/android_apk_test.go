package mitm

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParsePMPathOutput(t *testing.T) {
	t.Parallel()

	raw := `
package:/data/app/~~abc/com.example-1/base.apk
package:/data/app/~~abc/com.example-1/split_config.arm64_v8a.apk
`
	got := parsePMPathOutput(raw)
	want := []string{
		"/data/app/~~abc/com.example-1/base.apk",
		"/data/app/~~abc/com.example-1/split_config.arm64_v8a.apk",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parsePMPathOutput() = %v, want %v", got, want)
	}
	base, extras := splitBaseAndExtras(got)
	if filepath.Base(base) != "base.apk" || len(extras) != 1 {
		t.Fatalf("splitBaseAndExtras() = (%q, %v)", base, extras)
	}
}

func TestPatchDecodedAPKDir(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		manifest string
	}{
		{
			name: "insert networkSecurityConfig attribute",
			manifest: `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application android:label="Demo" android:allowBackup="true">
    <activity android:name=".MainActivity"/>
  </application>
</manifest>`,
		},
		{
			name: "replace existing networkSecurityConfig attribute",
			manifest: `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application
    android:label="Demo"
    android:networkSecurityConfig="@xml/old_nsc">
    <activity android:name=".MainActivity"/>
  </application>
</manifest>`,
		},
	}

	const fakePEM = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "AndroidManifest.xml"), []byte(tc.manifest), 0o644); err != nil {
				t.Fatalf("write manifest: %v", err)
			}
			if err := patchDecodedAPKDir(dir, []byte(fakePEM)); err != nil {
				t.Fatalf("patchDecodedAPKDir: %v", err)
			}

			gotManifest, err := os.ReadFile(filepath.Join(dir, "AndroidManifest.xml"))
			if err != nil {
				t.Fatalf("read manifest: %v", err)
			}
			if !strings.Contains(string(gotManifest), `android:networkSecurityConfig="@xml/kite_network_security_config"`) {
				t.Fatalf("manifest missing injected attribute:\n%s", string(gotManifest))
			}
			if strings.Contains(string(gotManifest), "@xml/old_nsc") {
				t.Fatalf("old networkSecurityConfig was not replaced:\n%s", string(gotManifest))
			}
			if strings.Count(string(gotManifest), "android:networkSecurityConfig=") != 1 {
				t.Fatalf("expected single networkSecurityConfig attribute:\n%s", string(gotManifest))
			}

			gotCA, err := os.ReadFile(filepath.Join(dir, "res", "raw", "kite_root_ca.pem"))
			if err != nil || string(gotCA) != fakePEM {
				t.Fatalf("res/raw/kite_root_ca.pem = (%q, %v)", string(gotCA), err)
			}
			gotNSC, err := os.ReadFile(filepath.Join(dir, "res", "xml", "kite_network_security_config.xml"))
			if err != nil || !strings.Contains(string(gotNSC), `@raw/kite_root_ca`) {
				t.Fatalf("res/xml/kite_network_security_config.xml = (%q, %v)", string(gotNSC), err)
			}
		})
	}
}

func TestValidateAndroidPackageName(t *testing.T) {
	t.Parallel()

	for _, okPkg := range []string{"", "com.duitang.main", "com.example.app_1-beta"} {
		if err := validateAndroidPackageName(okPkg); err != nil {
			t.Fatalf("validateAndroidPackageName(%q) unexpected error: %v", okPkg, err)
		}
	}
	for _, badPkg := range []string{"com.a;id", "../evil", "com.a$(whoami)", "com.a b"} {
		if err := validateAndroidPackageName(badPkg); err == nil {
			t.Fatalf("validateAndroidPackageName(%q) expected error, got nil", badPkg)
		}
	}
}
