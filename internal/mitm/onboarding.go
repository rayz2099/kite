package mitm

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// OnboardingInfo 描述局域网移动设备 CA 下载与 HTTP 代理接入指引。
type OnboardingInfo struct {
	Running           bool     `json:"running"`
	URL               string   `json:"url"`
	CertURL           string   `json:"certUrl"`
	MobileConfigURL   string   `json:"mobileConfigUrl"`
	AndroidHash       string   `json:"androidHash,omitempty"`
	AndroidSysCertURL string   `json:"androidSysCertUrl,omitempty"`
	AndroidNSCURL     string   `json:"androidNscUrl,omitempty"`
	AndroidMagiskURL  string   `json:"androidMagiskUrl,omitempty"`
	ProxyHost         string   `json:"proxyHost"`
	ProxyPort         int      `json:"proxyPort"`
	LANIPs            []string `json:"lanIps"`
	Fingerprint       string   `json:"fingerprint"`
}

// OnboardingServer 在用户打开移动端接入弹窗时按需监听局域网 HTTP 端口，
// 直接提供 Root CA 证书与 iOS .mobileconfig 描述文件下载，关闭弹窗后立即停机。
type OnboardingServer struct {
	ca *CAManager

	mu        sync.Mutex
	srv       *http.Server
	port      int
	lanIP     string
	lanIPs    []string
	proxyPort int
}

// NewOnboardingServer 构造绑定到 CAManager 的移动端证书分发服务。
func NewOnboardingServer(ca *CAManager) *OnboardingServer {
	return &OnboardingServer{ca: ca}
}

// Start 启动局域网证书引导 HTTP 服务（若已运行则更新代理端口提示并返回最新连接信息）。
func (o *OnboardingServer) Start(proxyPort int) (OnboardingInfo, error) {
	if o.ca == nil {
		return OnboardingInfo{}, fmt.Errorf("missing ca manager: %w", ErrInvalidConfig)
	}
	if err := o.ca.Ensure(); err != nil {
		return OnboardingInfo{}, err
	}
	fp, err := o.ca.FingerprintSHA256()
	if err != nil {
		return OnboardingInfo{}, err
	}
	androidHash, err := o.ca.AndroidSystemHash()
	if err != nil {
		return OnboardingInfo{}, err
	}

	lanIPs := DetectLANIPs()
	primaryIP := "127.0.0.1"
	if len(lanIPs) > 0 {
		primaryIP = lanIPs[0]
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	o.proxyPort = proxyPort
	o.lanIPs = lanIPs
	o.lanIP = primaryIP

	if o.srv == nil {
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			return OnboardingInfo{}, fmt.Errorf("listen mitm onboarding: %w", err)
		}
		o.port = ln.Addr().(*net.TCPAddr).Port
		mux := http.NewServeMux()
		mux.HandleFunc("GET /", o.handleIndex)
		mux.HandleFunc("GET /kite-ca.crt", o.handleCert)
		mux.HandleFunc("GET /kite-ca.cer", o.handleCert)
		mux.HandleFunc("GET /kite-ca.mobileconfig", o.handleMobileConfig)
		mux.HandleFunc("GET /kite-ca-android.0", o.handleAndroidSysCert)
		mux.HandleFunc("GET /network-security-config.xml", o.handleAndroidNSC)
		mux.HandleFunc("GET /kite-ca-magisk.zip", o.handleAndroidMagiskZip)

		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		o.srv = srv
		go func() {
			if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				_ = serveErr
			}
		}()
	}

	return o.infoLocked(fp, androidHash), nil
}

// Info 返回当前局域网接入信息（未启动时 Running 为 false）。
func (o *OnboardingServer) Info() OnboardingInfo {
	fp, _ := o.ca.FingerprintSHA256()
	androidHash, _ := o.ca.AndroidSystemHash()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.srv == nil {
		lanIPs := DetectLANIPs()
		primary := ""
		if len(lanIPs) > 0 {
			primary = lanIPs[0]
		}
		return OnboardingInfo{
			Running:     false,
			AndroidHash: androidHash,
			ProxyHost:   primary,
			ProxyPort:   o.proxyPort,
			LANIPs:      lanIPs,
			Fingerprint: fp,
		}
	}
	return o.infoLocked(fp, androidHash)
}

// Stop 关闭局域网证书引导服务并释放监听端口。
func (o *OnboardingServer) Stop(ctx context.Context) error {
	o.mu.Lock()
	srv := o.srv
	o.srv = nil
	o.port = 0
	o.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (o *OnboardingServer) infoLocked(fingerprint, androidHash string) OnboardingInfo {
	baseURL := "http://" + net.JoinHostPort(o.lanIP, strconv.Itoa(o.port))
	return OnboardingInfo{
		Running:           true,
		URL:               baseURL + "/",
		CertURL:           baseURL + "/kite-ca.crt",
		MobileConfigURL:   baseURL + "/kite-ca.mobileconfig",
		AndroidHash:       androidHash,
		AndroidSysCertURL: baseURL + "/kite-ca-android.0",
		AndroidNSCURL:     baseURL + "/network-security-config.xml",
		AndroidMagiskURL:  baseURL + "/kite-ca-magisk.zip",
		ProxyHost:         o.lanIP,
		ProxyPort:         o.proxyPort,
		LANIPs:            append([]string(nil), o.lanIPs...),
		Fingerprint:       fingerprint,
	}
}

func (o *OnboardingServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	proxyHost := o.lanIP
	proxyPort := o.proxyPort
	o.mu.Unlock()
	if r.Host != "" {
		if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
			proxyHost = h
		} else if err != nil {
			proxyHost = r.Host
		}
	}
	fp, _ := o.ca.FingerprintSHA256()
	androidHash, _ := o.ca.AndroidSystemHash()
	sysCertLabel := "System CA (.0)"
	if androidHash != "" {
		sysCertLabel = "System CA (" + androidHash + ".0)"
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Kite Root CA Onboarding</title>
  <style>
    body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:640px;margin:28px auto;padding:0 16px;color:#111;line-height:1.5}
    .card{border:1px solid #e5e7eb;border-radius:12px;padding:16px;margin:14px 0;background:#fafafa}
    .btn{display:inline-block;padding:10px 16px;border-radius:8px;background:#0a84ff;color:#fff;text-decoration:none;font-weight:600;margin-right:8px;margin-top:8px}
    .btn-sec{background:#374151}
    code{background:#eee;padding:2px 6px;border-radius:4px;font-size:13px}
    .note{font-size:12.5px;color:#4b5563;margin-top:10px}
  </style>
</head>
<body>
  <h2>Kite HTTPS Capture Setup</h2>
  <div class="card">
    <strong>1. Configure Wi-Fi HTTP Proxy</strong>
    <p>Server: <code>%s</code> &nbsp; Port: <code>%d</code></p>
  </div>
  <div class="card">
    <strong>2. Download Root Certificate</strong><br/>
    <a class="btn" href="/kite-ca.mobileconfig">iOS Profile (.mobileconfig)</a>
    <a class="btn" href="/kite-ca.crt">Android User CA (.crt)</a>
    <br/>
    <a class="btn btn-sec" href="/network-security-config.xml">network_security_config.xml</a>
    <a class="btn btn-sec" href="/kite-ca-android.0">%s</a>
    <a class="btn btn-sec" href="/kite-ca-magisk.zip">Magisk Module (.zip)</a>
    <p style="font-size:12px;color:#555;margin-top:10px">SHA-256: <code>%s</code></p>
  </div>
  <div class="card">
    <strong>3. Enable Full Trust</strong>
    <p><b>iOS / iPadOS</b>: Settings &rarr; General &rarr; VPN &amp; Device Management (install profile), then Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable Kite Root CA.</p>
    <p><b>Android</b>: Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate.</p>
    <p class="note"><b>Android 7+ note</b>: Release apps ignore user-installed CAs by default. For in-house/debug apps, add <code>network_security_config.xml</code>. For third-party apps without rooting a phone, connect an Android Emulator (Google APIs image) via USB and run <code>kite mitm android setup</code> to configure <code>adb reverse</code> and mount the system CA automatically.</p>
  </div>
</body>
</html>`, html.EscapeString(proxyHost), proxyPort, html.EscapeString(sysCertLabel), html.EscapeString(fp))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(page))
}

func (o *OnboardingServer) handleCert(w http.ResponseWriter, _ *http.Request) {
	der, err := o.ca.CertDER()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="kite-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

func (o *OnboardingServer) handleMobileConfig(w http.ResponseWriter, _ *http.Request) {
	der, err := o.ca.CertDER()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload := BuildIOSMobileConfig(der)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="KiteRootCA.mobileconfig"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (o *OnboardingServer) handleAndroidSysCert(w http.ResponseWriter, _ *http.Request) {
	pemBytes, err := o.ca.CertPEM()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hash, err := o.ca.AndroidSystemHash()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.0"`, hash))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

func (o *OnboardingServer) handleAndroidNSC(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="network_security_config.xml"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(BuildAndroidNetworkSecurityConfig())
}

func (o *OnboardingServer) handleAndroidMagiskZip(w http.ResponseWriter, _ *http.Request) {
	pemBytes, err := o.ca.CertPEM()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hash, err := o.ca.AndroidSystemHash()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	zipBytes, err := BuildAndroidMagiskModuleZip(pemBytes, hash)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="kite-root-ca-magisk.zip"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
}

// DetectLANIPs 扫描本机活动的非回环、非 CGNAT(100.64/10)、非 Link-Local IPv4 地址，供手机扫码连接优先展示。
func DetectLANIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var preferred []string
	var fallback []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			// 跳过 198.18.0.0/15（sing-box TUN）和 100.64.0.0/10（Tailscale），优先局域网 RFC1918 地址。
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				continue
			}
			if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
				fallback = append(fallback, v4.String())
				continue
			}
			if v4.IsPrivate() {
				preferred = append(preferred, v4.String())
			} else {
				fallback = append(fallback, v4.String())
			}
		}
	}
	sort.Strings(preferred)
	sort.Strings(fallback)
	return append(preferred, fallback...)
}
