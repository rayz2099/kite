package mitm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var androidHostnameRegexp = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)

const (
	androidApexCACertsDir   = "/apex/com.android.conscrypt/cacerts"
	androidSystemCACertsDir = "/system/etc/security/cacerts"
	androidTmpDir           = "/data/local/tmp"
	androidOverlayDir       = "/dev/kite-cacerts"
	androidApexOverlayDir   = "/dev/kite-apex-cacerts"
	androidProbeTimeout     = 2 * time.Second
)

// ErrADBNotFound 表示本机 PATH 中未找到 adb 命令，无法执行 Android 设备自动接入。
var ErrADBNotFound = errors.New("mitm: adb not found in PATH")

// AndroidCommandRunner 抽象外部 adb 命令执行，便于单元测试注入桩实现。
type AndroidCommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "adb" {
		if _, err := exec.LookPath("adb"); err != nil {
			return "", fmt.Errorf("install android platform-tools or add adb to PATH: %w", ErrADBNotFound)
		}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	var errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		stderr := strings.TrimSpace(errBuf.String())
		stdout := strings.TrimSpace(out.String())
		detail := stderr
		if detail == "" {
			detail = stdout
		}
		if detail != "" {
			return stdout, fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), detail, err)
		}
		return stdout, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(out.String()), nil
}

// AndroidDevice 描述已连接 ADB 设备的能力探测结果与当前代理/系统 CA 状态。
type AndroidDevice struct {
	Serial            string `json:"serial"`
	State             string `json:"state"`
	Model             string `json:"model,omitempty"`
	Device            string `json:"device,omitempty"`
	Product           string `json:"product,omitempty"`
	SDKInt            int    `json:"sdkInt,omitempty"`
	IsEmulator        bool   `json:"isEmulator"`
	Proxy             string `json:"proxy,omitempty"`
	RootMode          string `json:"rootMode"` // "none" | "adbd" | "su"
	SystemCAInstalled bool   `json:"systemCaInstalled"`
	CertFilename      string `json:"certFilename,omitempty"`
}

// AndroidSetupOptions 定义通过 ADB 一键配置 Android 代理与系统 CA 注入的参数。
type AndroidSetupOptions struct {
	Serial         string `json:"serial,omitempty"`
	Mode           string `json:"mode,omitempty"` // "usb" | "lan"
	ProxyHost      string `json:"proxyHost,omitempty"`
	ProxyPort      int    `json:"proxyPort"`
	InjectSystemCA bool   `json:"injectSystemCa"`
}

// AndroidSetupResult 汇总 Android 代理设置与系统 CA 注入结果及后续建议。
type AndroidSetupResult struct {
	Device           AndroidDevice `json:"device"`
	Mode             string        `json:"mode"`
	ProxyAddress     string        `json:"proxyAddress"`
	ReverseActive    bool          `json:"reverseActive"`
	SystemCAInjected bool          `json:"systemCaInjected"`
	SystemCAMethod   string        `json:"systemCaMethod"` // "already_installed" | "tmpfs_apex" | "tmpfs_system" | "skipped_no_root" | "disabled"
	Notes            []string      `json:"notes,omitempty"`
}

// ListAndroidDevices 扫描当前 ADB 连接的所有 Android 设备并探测系统版本、Root 能力与 Kite CA 状态。
func ListAndroidDevices(ctx context.Context, ca *CAManager) ([]AndroidDevice, error) {
	return listAndroidDevicesWithRunner(ctx, execCommandRunner{}, ca)
}

func listAndroidDevicesWithRunner(ctx context.Context, r AndroidCommandRunner, ca *CAManager) ([]AndroidDevice, error) {
	out, err := r.Run(ctx, "adb", "devices", "-l")
	if err != nil {
		return nil, fmt.Errorf("list adb devices: %w", err)
	}
	certFilename := ""
	if ca != nil {
		if hash, hashErr := ca.AndroidSystemHash(); hashErr == nil && hash != "" {
			certFilename = hash + ".0"
		}
	}
	devices := parseADBDevices(out)
	for i := range devices {
		devices[i].RootMode = "none"
		devices[i].CertFilename = certFilename
		if devices[i].State != "device" {
			continue
		}
		probeAndroidDevice(ctx, r, &devices[i], certFilename)
	}
	return devices, nil
}

// SetupAndroidDevice 为指定 Android 设备配置 USB reverse 或 LAN 代理，并按设备能力非破坏性注入系统 CA。
func SetupAndroidDevice(ctx context.Context, ca *CAManager, opts AndroidSetupOptions) (AndroidSetupResult, error) {
	return setupAndroidDeviceWithRunner(ctx, execCommandRunner{}, ca, opts)
}

func setupAndroidDeviceWithRunner(
	ctx context.Context,
	r AndroidCommandRunner,
	ca *CAManager,
	opts AndroidSetupOptions,
) (AndroidSetupResult, error) {
	if opts.ProxyPort <= 0 {
		return AndroidSetupResult{}, fmt.Errorf("invalid proxy port %d: %w", opts.ProxyPort, ErrInvalidConfig)
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "usb"
	}
	if mode != "usb" && mode != "lan" {
		return AndroidSetupResult{}, fmt.Errorf("invalid android setup mode %q (want usb or lan): %w", opts.Mode, ErrInvalidConfig)
	}
	proxyHost := strings.TrimSpace(opts.ProxyHost)
	if mode == "lan" {
		if proxyHost == "" {
			return AndroidSetupResult{}, fmt.Errorf("proxy host is required for lan mode: %w", ErrInvalidConfig)
		}
		if err := validateAndroidProxyHost(proxyHost); err != nil {
			return AndroidSetupResult{}, err
		}
	} else if proxyHost != "" {
		if err := validateAndroidProxyHost(proxyHost); err != nil {
			return AndroidSetupResult{}, err
		}
	}

	devices, err := listAndroidDevicesWithRunner(ctx, r, ca)
	if err != nil {
		return AndroidSetupResult{}, err
	}
	dev, err := resolveTargetAndroidDevice(devices, opts.Serial)
	if err != nil {
		return AndroidSetupResult{}, err
	}

	res := AndroidSetupResult{
		Device:         dev,
		Mode:           mode,
		SystemCAMethod: "disabled",
	}

	switch mode {
	case "usb":
		portSpec := fmt.Sprintf("tcp:%d", opts.ProxyPort)
		if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "reverse", portSpec, portSpec); err != nil {
			return AndroidSetupResult{}, fmt.Errorf("adb reverse %s: %w", dev.Serial, err)
		}
		res.ReverseActive = true
		res.ProxyAddress = fmt.Sprintf("127.0.0.1:%d", opts.ProxyPort)
	case "lan":
		res.ProxyAddress = fmt.Sprintf("%s:%d", proxyHost, opts.ProxyPort)
	}

	if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "settings", "put", "global", "http_proxy", res.ProxyAddress); err != nil {
		return AndroidSetupResult{}, fmt.Errorf("set global http_proxy on %s: %w", dev.Serial, err)
	}
	res.Device.Proxy = res.ProxyAddress

	if !opts.InjectSystemCA {
		return res, nil
	}
	if ca == nil {
		return AndroidSetupResult{}, fmt.Errorf("missing ca manager: %w", ErrInvalidConfig)
	}
	if res.Device.SystemCAInstalled {
		res.SystemCAInjected = true
		res.SystemCAMethod = "already_installed"
		return res, nil
	}

	// 模拟器默认可能以 shell 身份运行，自动尝试一次 adb root 以免除手动步骤。
	if res.Device.IsEmulator && res.Device.RootMode == "none" {
		if _, rootErr := r.Run(ctx, "adb", "-s", res.Device.Serial, "root"); rootErr == nil {
			_, _ = r.Run(ctx, "adb", "-s", res.Device.Serial, "wait-for-device")
			if uid, uidErr := r.Run(ctx, "adb", "-s", res.Device.Serial, "shell", "id", "-u"); uidErr == nil && strings.TrimSpace(uid) == "0" {
				res.Device.RootMode = "adbd"
			}
		}
	}

	if res.Device.RootMode == "none" {
		res.SystemCAInjected = false
		res.SystemCAMethod = "skipped_no_root"
		res.Notes = append(res.Notes,
			"Android 7+ (API 24+) ignores user-installed CAs by default for release apps.",
			"Proxy is active for HTTP traffic, HTTPS metadata (host/TLS status), and debug/in-house apps configured with network_security_config.xml.",
			"For third-party HTTPS plaintext without rooting this phone, use an Android Emulator (Google APIs image, not Google Play) with Kite ADB setup, or test on iOS.",
		)
		return res, nil
	}

	method, err := injectAndroidSystemCA(ctx, r, ca, res.Device)
	if err != nil {
		return AndroidSetupResult{}, err
	}
	res.SystemCAInjected = true
	res.SystemCAMethod = method
	res.Device.SystemCAInstalled = true
	if res.Device.SDKInt >= 34 {
		res.Notes = append(res.Notes, "System CA mounted via tmpfs overlay into Conscrypt APEX; reboot clears it automatically.")
	} else {
		res.Notes = append(res.Notes, "System CA mounted via tmpfs overlay into /system/etc/security/cacerts; reboot clears it automatically.")
	}
	return res, nil
}

// CleanupAndroidDevice 清除目标设备的全局 HTTP 代理设置并移除可选的 adb reverse 映射。
func CleanupAndroidDevice(ctx context.Context, serial string, proxyPort int) error {
	return cleanupAndroidDeviceWithRunner(ctx, execCommandRunner{}, serial, proxyPort)
}

func cleanupAndroidDeviceWithRunner(ctx context.Context, r AndroidCommandRunner, serial string, proxyPort int) error {
	devices, err := listAndroidDevicesWithRunner(ctx, r, nil)
	if err != nil {
		return err
	}
	dev, err := resolveTargetAndroidDevice(devices, serial)
	if err != nil {
		return err
	}
	if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "settings", "put", "global", "http_proxy", ":0"); err != nil {
		return fmt.Errorf("reset global http_proxy on %s: %w", dev.Serial, err)
	}
	if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "settings", "delete", "global", "http_proxy"); err != nil {
		return fmt.Errorf("delete global http_proxy on %s: %w", dev.Serial, err)
	}
	if proxyPort > 0 {
		// reverse 映射可能从未建立（例如此前使用 LAN 模式），清理时忽略未找到规则的报错。
		_, _ = r.Run(ctx, "adb", "-s", dev.Serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", proxyPort))
	}
	return nil
}

func parseADBDevices(out string) []AndroidDevice {
	var devices []AndroidDevice
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "List of devices attached") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dev := AndroidDevice{
			Serial:     fields[0],
			State:      fields[1],
			IsEmulator: strings.HasPrefix(fields[0], "emulator-"),
		}
		for _, tok := range fields[2:] {
			k, v, ok := strings.Cut(tok, ":")
			if !ok {
				continue
			}
			switch k {
			case "model":
				dev.Model = v
			case "device":
				dev.Device = v
			case "product":
				dev.Product = v
			}
		}
		devices = append(devices, dev)
	}
	return devices
}

func probeAndroidDevice(ctx context.Context, r AndroidCommandRunner, dev *AndroidDevice, certFilename string) {
	if sdkOut, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "getprop", "ro.build.version.sdk"); err == nil {
		if sdk, convErr := strconv.Atoi(strings.TrimSpace(sdkOut)); convErr == nil {
			dev.SDKInt = sdk
		}
	}
	if !dev.IsEmulator {
		if qemuOut, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "getprop", "ro.kernel.qemu"); err == nil {
			dev.IsEmulator = strings.TrimSpace(qemuOut) == "1"
		}
	}
	if proxyOut, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "settings", "get", "global", "http_proxy"); err == nil {
		p := strings.TrimSpace(proxyOut)
		if p != "" && p != "null" && p != ":0" {
			dev.Proxy = p
		}
	}
	if uidOut, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", "id", "-u"); err == nil && strings.TrimSpace(uidOut) == "0" {
		dev.RootMode = "adbd"
	} else {
		suCtx, cancel := context.WithTimeout(ctx, androidProbeTimeout)
		suOut, suErr := r.Run(suCtx, "adb", "-s", dev.Serial, "shell", "su", "-c", "id")
		cancel()
		if suErr == nil && strings.Contains(suOut, "uid=0") {
			dev.RootMode = "su"
		}
	}
	if certFilename != "" {
		var checkCmd string
		if dev.SDKInt >= 34 {
			// Android 14+ 优先校验 Conscrypt APEX 证书库，避免仅存在 legacy 目录时误报已信任。
			checkCmd = fmt.Sprintf("if [ -f %s/%s ]; then echo 1; else echo 0; fi", androidApexCACertsDir, certFilename)
		} else {
			checkCmd = fmt.Sprintf("if [ -f %s/%s ] || [ -f %s/%s ]; then echo 1; else echo 0; fi",
				androidApexCACertsDir, certFilename, androidSystemCACertsDir, certFilename)
		}
		if out, err := r.Run(ctx, "adb", "-s", dev.Serial, "shell", checkCmd); err == nil && strings.TrimSpace(out) == "1" {
			dev.SystemCAInstalled = true
		}
	}
}

func resolveTargetAndroidDevice(devices []AndroidDevice, serial string) (AndroidDevice, error) {
	trimmed := strings.TrimSpace(serial)
	if trimmed != "" {
		for _, d := range devices {
			if d.Serial == trimmed {
				if d.State != "device" {
					return AndroidDevice{}, fmt.Errorf("android device %s is in state %q (expected device)", trimmed, d.State)
				}
				return d, nil
			}
		}
		return AndroidDevice{}, fmt.Errorf("android device %s not found", trimmed)
	}

	var online []AndroidDevice
	for _, d := range devices {
		if d.State == "device" {
			online = append(online, d)
		}
	}
	switch len(online) {
	case 0:
		return AndroidDevice{}, errors.New("no online android device found via adb")
	case 1:
		return online[0], nil
	default:
		serials := make([]string, 0, len(online))
		for _, d := range online {
			serials = append(serials, d.Serial)
		}
		return AndroidDevice{}, fmt.Errorf("multiple android devices connected (%s); specify --serial", strings.Join(serials, ", "))
	}
}

func injectAndroidSystemCA(ctx context.Context, r AndroidCommandRunner, ca *CAManager, dev AndroidDevice) (string, error) {
	certPEM, err := ca.CertPEM()
	if err != nil {
		return "", fmt.Errorf("read mitm ca pem: %w", err)
	}
	hash, err := ca.AndroidSystemHash()
	if err != nil {
		return "", err
	}
	certFile := hash + ".0"

	tmpFile, err := os.CreateTemp("", "kite-ca-*.0")
	if err != nil {
		return "", fmt.Errorf("create temp android ca file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmpFile.Write(certPEM); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("write temp android ca file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close temp android ca file: %w", err)
	}

	remoteCert := androidTmpDir + "/" + certFile
	if _, err := r.Run(ctx, "adb", "-s", dev.Serial, "push", tmpPath, remoteCert); err != nil {
		return "", fmt.Errorf("push ca cert to %s: %w", dev.Serial, err)
	}

	script, method := buildAndroidTmpfsOverlayScript(remoteCert, certFile, dev.SDKInt)
	var errOut error
	// adb shell 会把后续参数按空格拼成单条远端命令，必须对 script 单引号转义，防止 ; 被 shell 用户提前切分。
	if dev.RootMode == "su" {
		_, errOut = r.Run(ctx, "adb", "-s", dev.Serial, "shell", "su -c "+shellSingleQuote(script))
	} else {
		_, errOut = r.Run(ctx, "adb", "-s", dev.Serial, "shell", "sh -c "+shellSingleQuote(script))
	}
	if errOut != nil {
		return "", fmt.Errorf("mount system ca overlay on %s: %w", dev.Serial, errOut)
	}
	return method, nil
}

func validateAndroidProxyHost(host string) error {
	trimmed := strings.TrimSpace(host)
	if net.ParseIP(trimmed) != nil {
		return nil
	}
	if androidHostnameRegexp.MatchString(trimmed) && !strings.Contains(trimmed, "..") {
		return nil
	}
	return fmt.Errorf("invalid proxy host %q: %w", host, ErrInvalidConfig)
}

func buildAndroidTmpfsOverlayScript(remoteCert, certFile string, sdkInt int) (string, string) {
	// 将 chcon 用分号隔离于 && 链之外，避免 mkdir/mount/cp/chmod 失败被 || true 吞掉后继续 mount --bind 空目录。
	legacyBlock := fmt.Sprintf(
		"mkdir -p %s && mount -t tmpfs tmpfs %s && cp -f %s/* %s/ && cp -f %s %s/%s && chown root:root %s/* && chmod 644 %s/*; chcon u:object_r:system_file:s0 %s/* 2>/dev/null || true; mount --bind %s %s",
		androidOverlayDir, androidOverlayDir,
		androidSystemCACertsDir, androidOverlayDir,
		remoteCert, androidOverlayDir, certFile,
		androidOverlayDir, androidOverlayDir, androidOverlayDir,
		androidOverlayDir, androidSystemCACertsDir,
	)
	if sdkInt >= 34 {
		apexBlock := fmt.Sprintf(
			"mkdir -p %s && mount -t tmpfs tmpfs %s && cp -f %s/* %s/ && cp -f %s %s/%s && chown root:root %s/* && chmod 644 %s/*; chcon u:object_r:system_file:s0 %s/* 2>/dev/null || true; mount --bind %s %s",
			androidApexOverlayDir, androidApexOverlayDir,
			androidApexCACertsDir, androidApexOverlayDir,
			remoteCert, androidApexOverlayDir, certFile,
			androidApexOverlayDir, androidApexOverlayDir, androidApexOverlayDir,
			androidApexOverlayDir, androidApexCACertsDir,
		)
		script := fmt.Sprintf("set -e; %s; if [ -d %s ]; then %s; fi; rm -f %s", legacyBlock, androidApexCACertsDir, apexBlock, shellSingleQuote(remoteCert))
		return script, "tmpfs_apex"
	}
	return fmt.Sprintf("set -e; %s; rm -f %s", legacyBlock, shellSingleQuote(remoteCert)), "tmpfs_system"
}
