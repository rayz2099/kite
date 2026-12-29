package mitm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	kiteDebugKeyAlias  = "kite-debug"
	kiteDebugStorePass = "android"
)

var (
	applicationTagRegexp = regexp.MustCompile(`(?s)<application\b[^>]*>`)
	networkSecAttrRegexp = regexp.MustCompile(`android:networkSecurityConfig\s*=\s*"[^"]*"`)
	androidPkgNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

func validateAndroidPackageName(pkg string) error {
	if pkg == "" {
		return nil
	}
	if !androidPkgNameRegexp.MatchString(pkg) || strings.Contains(pkg, "..") {
		return fmt.Errorf("invalid android package name %q: %w", pkg, ErrInvalidConfig)
	}
	return nil
}

// AndroidPatchAPKOptions 定义对第三方 APK 注入 Kite Root CA 与网络安全配置并重签名的参数。
type AndroidPatchAPKOptions struct {
	Serial      string `json:"serial,omitempty"`
	Package     string `json:"package,omitempty"`
	APKPath     string `json:"apkPath,omitempty"`
	OutputPath  string `json:"outputPath,omitempty"`
	Install     bool   `json:"install"`
	KeepWorkDir bool   `json:"keepWorkDir,omitempty"`
}

// AndroidPatchAPKResult 汇总 APK 重打包、签名与可选安装的结果。
type AndroidPatchAPKResult struct {
	Package      string   `json:"package,omitempty"`
	InputAPK     string   `json:"inputApk"`
	OutputAPK    string   `json:"outputApk"`
	SplitCount   int      `json:"splitCount"`
	Installed    bool     `json:"installed"`
	CertEmbedded bool     `json:"certEmbedded"`
	Notes        []string `json:"notes,omitempty"`
}

type androidAPKTools struct {
	apktool   string
	keytool   string
	zipalign  string
	apksigner string
}

// PatchAndroidAPK 反编译目标 APK 资源、注入信任 Kite Root CA 的 network_security_config 并用调试密钥重签名，
// 让未 Root Android 7+ 真机也可配合代理抓取未加固/未做底层 Pinning 的第三方应用明文流量。
func PatchAndroidAPK(ctx context.Context, ca *CAManager, keystorePath string, opts AndroidPatchAPKOptions) (AndroidPatchAPKResult, error) {
	return patchAndroidAPKWithRunner(ctx, execCommandRunner{}, ca, keystorePath, opts)
}

func patchAndroidAPKWithRunner(
	ctx context.Context,
	r AndroidCommandRunner,
	ca *CAManager,
	keystorePath string,
	opts AndroidPatchAPKOptions,
) (AndroidPatchAPKResult, error) {
	if ca == nil {
		return AndroidPatchAPKResult{}, fmt.Errorf("missing ca manager: %w", ErrInvalidConfig)
	}
	pkg := strings.TrimSpace(opts.Package)
	apkPath := strings.TrimSpace(opts.APKPath)
	if pkg == "" && apkPath == "" {
		return AndroidPatchAPKResult{}, fmt.Errorf("either package or apk path is required: %w", ErrInvalidConfig)
	}
	if err := validateAndroidPackageName(pkg); err != nil {
		return AndroidPatchAPKResult{}, err
	}
	if strings.TrimSpace(keystorePath) == "" {
		return AndroidPatchAPKResult{}, fmt.Errorf("keystore path is required: %w", ErrInvalidConfig)
	}

	tools, err := resolveAndroidAPKTools()
	if err != nil {
		return AndroidPatchAPKResult{}, err
	}
	caPEM, err := ca.CertPEM()
	if err != nil {
		return AndroidPatchAPKResult{}, fmt.Errorf("read mitm ca pem: %w", err)
	}
	if err := ensureAndroidDebugKeystore(ctx, r, tools.keytool, keystorePath); err != nil {
		return AndroidPatchAPKResult{}, err
	}

	workDir, err := os.MkdirTemp("", "kite-apk-patch-*")
	if err != nil {
		return AndroidPatchAPKResult{}, fmt.Errorf("create apk work dir: %w", err)
	}
	if !opts.KeepWorkDir {
		defer func() { _ = os.RemoveAll(workDir) }()
	}

	var (
		dev       AndroidDevice
		hasDevice bool
		baseAPK   string
		splitAPKs []string
	)
	if apkPath != "" {
		if _, statErr := os.Stat(apkPath); statErr != nil {
			return AndroidPatchAPKResult{}, fmt.Errorf("stat input apk %s: %w", apkPath, statErr)
		}
		baseAPK = apkPath
	} else {
		devices, listErr := listAndroidDevicesWithRunner(ctx, r, ca)
		if listErr != nil {
			return AndroidPatchAPKResult{}, listErr
		}
		dev, err = resolveTargetAndroidDevice(devices, opts.Serial)
		if err != nil {
			return AndroidPatchAPKResult{}, err
		}
		hasDevice = true

		pmOut, pmErr := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "pm", "path", pkg)
		if pmErr != nil {
			return AndroidPatchAPKResult{}, fmt.Errorf("query pm path for %s: %w", pkg, pmErr)
		}
		remotePaths := parsePMPathOutput(pmOut)
		if len(remotePaths) == 0 {
			return AndroidPatchAPKResult{}, fmt.Errorf("package %s not found on device %s", pkg, dev.Serial)
		}

		pullDir := filepath.Join(workDir, "pulled")
		if err := os.MkdirAll(pullDir, 0o755); err != nil {
			return AndroidPatchAPKResult{}, fmt.Errorf("create pull dir: %w", err)
		}
		var pulled []string
		for i, rp := range remotePaths {
			name := filepath.Base(rp)
			if name == "" || name == "." {
				name = fmt.Sprintf("part-%d.apk", i)
			}
			localPath := filepath.Join(pullDir, name)
			if _, pullErr := r.Run(ctx, "adb", "-s", dev.Serial, "pull", rp, localPath); pullErr != nil {
				return AndroidPatchAPKResult{}, fmt.Errorf("pull %s: %w", rp, pullErr)
			}
			pulled = append(pulled, localPath)
		}
		baseAPK, splitAPKs = splitBaseAndExtras(pulled)
	}

	outAPK := strings.TrimSpace(opts.OutputPath)
	if outAPK == "" {
		baseName := pkg
		if baseName == "" {
			baseName = strings.TrimSuffix(filepath.Base(baseAPK), filepath.Ext(baseAPK))
		}
		outAPK = filepath.Join(os.TempDir(), baseName+"-kite-patched.apk")
	} else {
		if err := os.MkdirAll(filepath.Dir(outAPK), 0o755); err != nil {
			return AndroidPatchAPKResult{}, fmt.Errorf("create output apk dir: %w", err)
		}
	}

	decodedDir := filepath.Join(workDir, "decoded")
	if _, err := r.Run(ctx, tools.apktool, "d", "--no-src", "-f", "-o", decodedDir, baseAPK); err != nil {
		return AndroidPatchAPKResult{}, fmt.Errorf("apktool decode: %w", err)
	}
	if err := patchDecodedAPKDir(decodedDir, caPEM); err != nil {
		return AndroidPatchAPKResult{}, err
	}

	unsignedAPK := filepath.Join(workDir, "unsigned.apk")
	if _, err := r.Run(ctx, tools.apktool, "b", "-o", unsignedAPK, decodedDir); err != nil {
		return AndroidPatchAPKResult{}, fmt.Errorf("apktool build: %w", err)
	}

	if err := alignAndSignAPK(ctx, r, tools, keystorePath, unsignedAPK, outAPK); err != nil {
		return AndroidPatchAPKResult{}, err
	}

	signedSplits := make([]string, 0, len(splitAPKs))
	for i, sp := range splitAPKs {
		dst := filepath.Join(workDir, fmt.Sprintf("split-signed-%d.apk", i))
		if err := alignAndSignAPK(ctx, r, tools, keystorePath, sp, dst); err != nil {
			return AndroidPatchAPKResult{}, fmt.Errorf("sign split apk %s: %w", filepath.Base(sp), err)
		}
		signedSplits = append(signedSplits, dst)
	}

	res := AndroidPatchAPKResult{
		Package:      pkg,
		InputAPK:     baseAPK,
		OutputAPK:    outAPK,
		SplitCount:   len(splitAPKs),
		CertEmbedded: true,
	}

	if !opts.Install {
		res.Notes = append(res.Notes, "Patched APK is signed with Kite debug keystore; uninstall the original app before installing if signatures differ.")
		return res, nil
	}

	if !hasDevice {
		devices, listErr := listAndroidDevicesWithRunner(ctx, r, ca)
		if listErr != nil {
			return AndroidPatchAPKResult{}, listErr
		}
		dev, err = resolveTargetAndroidDevice(devices, opts.Serial)
		if err != nil {
			return AndroidPatchAPKResult{}, err
		}
	}
	if pkg != "" {
		// 原包签名与调试签名不同，先卸载以避免 INSTALL_FAILED_UPDATE_INCOMPATIBLE；若原包不存在则忽略错误。
		_, _ = r.Run(ctx, "adb", "-s", dev.Serial, "uninstall", pkg)
	}
	if len(signedSplits) == 0 {
		if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "install", "-r", outAPK); err != nil {
			return res, fmt.Errorf("install patched apk %s on %s: %w", outAPK, dev.Serial, err)
		}
	} else {
		args := append([]string{"-s", dev.Serial, "install-multiple", "-r", outAPK}, signedSplits...)
		if _, err := r.Run(ctx, "adb", args...); err != nil {
			return res, fmt.Errorf("install-multiple patched apk %s on %s: %w", outAPK, dev.Serial, err)
		}
	}
	res.Installed = true
	res.Notes = append(res.Notes, "Re-signed with Kite debug keystore and installed on "+dev.Serial+".")
	return res, nil
}

func resolveAndroidAPKTools() (androidAPKTools, error) {
	apktoolBin, err := exec.LookPath("apktool")
	if err != nil {
		return androidAPKTools{}, errors.New("mitm: apktool not found in PATH (install via `brew install apktool`)")
	}
	keytoolBin, err := exec.LookPath("keytool")
	if err != nil {
		return androidAPKTools{}, errors.New("mitm: keytool not found in PATH (install a JDK)")
	}
	zipalignBin := findBuildTool("zipalign")
	if zipalignBin == "" {
		return androidAPKTools{}, errors.New("mitm: zipalign not found in PATH or Android SDK build-tools")
	}
	apksignerBin := findBuildTool("apksigner")
	if apksignerBin == "" {
		return androidAPKTools{}, errors.New("mitm: apksigner not found in PATH or Android SDK build-tools")
	}
	return androidAPKTools{
		apktool:   apktoolBin,
		keytool:   keytoolBin,
		zipalign:  zipalignBin,
		apksigner: apksignerBin,
	}, nil
}

func findBuildTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	var roots []string
	for _, env := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			roots = append(roots, filepath.Join(v, "build-tools"))
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, "Library", "Android", "sdk", "build-tools"))
	}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for _, ver := range names {
			cand := filepath.Join(root, ver, name)
			if st, statErr := os.Stat(cand); statErr == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
}

func ensureAndroidDebugKeystore(ctx context.Context, r AndroidCommandRunner, keytoolBin, keystorePath string) error {
	if _, err := os.Stat(keystorePath); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(keystorePath), 0o755); err != nil {
		return fmt.Errorf("create keystore dir: %w", err)
	}
	_, err := r.Run(
		ctx,
		keytoolBin,
		"-genkeypair",
		"-noprompt",
		"-keystore", keystorePath,
		"-storepass", kiteDebugStorePass,
		"-alias", kiteDebugKeyAlias,
		"-keypass", kiteDebugStorePass,
		"-keyalg", "RSA",
		"-keysize", "2048",
		"-validity", "10000",
		"-dname", "CN=Kite Debug,O=Kite,C=US",
	)
	if err != nil {
		return fmt.Errorf("generate kite debug keystore: %w", err)
	}
	return nil
}

func alignAndSignAPK(
	ctx context.Context,
	r AndroidCommandRunner,
	tools androidAPKTools,
	keystorePath string,
	inAPK string,
	outAPK string,
) error {
	aligned := inAPK + ".aligned.apk"
	defer func() { _ = os.Remove(aligned) }()
	if _, err := r.Run(ctx, tools.zipalign, "-f", "-p", "4", inAPK, aligned); err != nil {
		return fmt.Errorf("zipalign %s: %w", filepath.Base(inAPK), err)
	}
	if _, err := r.Run(
		ctx,
		tools.apksigner,
		"sign",
		"--ks", keystorePath,
		"--ks-pass", "pass:"+kiteDebugStorePass,
		"--key-pass", "pass:"+kiteDebugStorePass,
		"--ks-key-alias", kiteDebugKeyAlias,
		"--out", outAPK,
		aligned,
	); err != nil {
		return fmt.Errorf("apksigner %s: %w", filepath.Base(inAPK), err)
	}
	return nil
}

func parsePMPathOutput(out string) []string {
	var paths []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if p, ok := strings.CutPrefix(line, "package:"); ok && strings.TrimSpace(p) != "" {
			paths = append(paths, strings.TrimSpace(p))
		}
	}
	return paths
}

func splitBaseAndExtras(apks []string) (string, []string) {
	if len(apks) == 0 {
		return "", nil
	}
	baseIdx := 0
	for i, p := range apks {
		if filepath.Base(p) == "base.apk" {
			baseIdx = i
			break
		}
	}
	base := apks[baseIdx]
	var extras []string
	for i, p := range apks {
		if i != baseIdx {
			extras = append(extras, p)
		}
	}
	return base, extras
}

func patchDecodedAPKDir(decodedDir string, caPEM []byte) error {
	rawDir := filepath.Join(decodedDir, "res", "raw")
	xmlDir := filepath.Join(decodedDir, "res", "xml")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return fmt.Errorf("create res/raw dir: %w", err)
	}
	if err := os.MkdirAll(xmlDir, 0o755); err != nil {
		return fmt.Errorf("create res/xml dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "kite_root_ca.pem"), caPEM, 0o644); err != nil {
		return fmt.Errorf("write res/raw/kite_root_ca.pem: %w", err)
	}
	nsc := `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
      <certificates src="@raw/kite_root_ca" />
    </trust-anchors>
  </base-config>
</network-security-config>
`
	if err := os.WriteFile(filepath.Join(xmlDir, "kite_network_security_config.xml"), []byte(nsc), 0o644); err != nil {
		return fmt.Errorf("write res/xml/kite_network_security_config.xml: %w", err)
	}

	manifestPath := filepath.Join(decodedDir, "AndroidManifest.xml")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read AndroidManifest.xml: %w", err)
	}
	updated, err := injectManifestNSC(string(data))
	if err != nil {
		return err
	}
	if err := os.WriteFile(manifestPath, []byte(updated), 0o644); err != nil {
		return fmt.Errorf("write AndroidManifest.xml: %w", err)
	}
	return nil
}

func injectManifestNSC(manifest string) (string, error) {
	loc := applicationTagRegexp.FindStringIndex(manifest)
	if loc == nil {
		return "", errors.New("mitm: <application> tag not found in AndroidManifest.xml")
	}
	tag := manifest[loc[0]:loc[1]]
	const desired = `android:networkSecurityConfig="@xml/kite_network_security_config"`
	var patchedTag string
	if networkSecAttrRegexp.MatchString(tag) {
		patchedTag = networkSecAttrRegexp.ReplaceAllString(tag, desired)
	} else {
		patchedTag = strings.Replace(tag, "<application", "<application "+desired, 1)
	}
	return manifest[:loc[0]] + patchedTag + manifest[loc[1]:], nil
}
