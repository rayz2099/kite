package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rayz2099/kite/internal/subscription"
)

const (
	// githubReleasesFeedURL 使用 GitHub 站点原生 Atom Feed 拉取发布列表，规避 api.github.com 匿名 60 次/小时 IP 限流（代理出口共享 IP 极易触发 403）。
	githubReleasesFeedURL = "https://github.com/rayz2099/kite/releases.atom"
	githubReleasesPageURL = "https://github.com/rayz2099/kite/releases"
	githubRepoURLPrefix   = "https://github.com/rayz2099/kite/"
	checksumAssetName     = "SHA256SUMS.txt"

	maxUpdateAssetBytes int64 = 256 << 20
	maxChecksumBytes    int64 = 1 << 20
	updateDownloadTimeout     = 5 * time.Minute

	updateSchedulerInitialDelay = 15 * time.Second
	updateSchedulerCheckTimeout = 30 * time.Second
)

var (
	// ErrInvalidReleaseURL 表示外部请求打开的发布链接不在官方 GitHub 仓库白名单前缀内。
	ErrInvalidReleaseURL = errors.New("app: invalid release url")
	// ErrUnsupportedOS 表示当前操作系统或架构未适配自动更新或默认浏览器拉起命令。
	ErrUnsupportedOS = errors.New("app: unsupported operating system")
	// ErrNoUpdateAvailable 表示当前已是最新版本，无需执行下载安装。
	ErrNoUpdateAvailable = errors.New("app: no update available")
	// ErrReleaseAssetNotFound 表示目标 Release 中缺少当前平台对应的安装包资产。
	ErrReleaseAssetNotFound = errors.New("app: release asset not found for current platform")
	// ErrChecksumNotFound 表示目标 Release 缺少 SHA256SUMS.txt 或校验清单中无对应文件名记录。
	ErrChecksumNotFound = errors.New("app: checksum entry not found")
	// ErrChecksumMismatch 表示下载的安装包 SHA-256 摘要与官方校验清单不一致。
	ErrChecksumMismatch = errors.New("app: downloaded asset sha256 mismatch")
	// ErrUpdateAssetTooLarge 表示下载的安装包体积超过安全上限。
	ErrUpdateAssetTooLarge = errors.New("app: update asset exceeds size limit")
)

type atomLink struct {
	Rel  string `xml:"rel,attr"`
	Href string `xml:"href,attr"`
}

type atomEntry struct {
	ID      string     `xml:"id"`
	Title   string     `xml:"title"`
	Updated string     `xml:"updated"`
	Links   []atomLink `xml:"link"`
	Content string     `xml:"content"`
}

type atomFeed struct {
	Entries []atomEntry `xml:"entry"`
}

type releaseRecord struct {
	tag         string
	htmlURL     string
	publishedAt string
	notes       string
}

// CheckUpdate 查询 GitHub Releases Atom Feed（含预发布版本）并与当前版本号做 SemVer 对比；支持直连或经由本地代理拉取。
func (s *KiteService) CheckUpdate(ctx context.Context, useProxy bool) (UpdateInfo, error) {
	st, err := s.store.State()
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("read profile state: %w", err)
	}

	current := cleanVersion(s.version)
	proxyURL := s.proxyURLForMode(st, useProxy)
	fetchOpts := subscription.FetchOptions{
		URL:       s.updateAPIURL,
		ProxyURL:  proxyURL,
		UserAgent: "Kite/" + cmp.Or(current, DefaultVersion),
	}
	resp, err := s.fetcher.FetchWithOptions(ctx, fetchOpts)
	if err != nil {
		var statusErr *subscription.HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			// 仓库尚未发布任何 Release 时按无更新处理，避免向用户误报异常错误。
			info := UpdateInfo{
				CurrentVersion: current,
				LatestVersion:  current,
				HasUpdate:      false,
				ReleaseURL:     githubReleasesPageURL,
			}
			s.setCachedUpdate(info)
			return info, nil
		}
		return UpdateInfo{}, fmt.Errorf("check update: %w", err)
	}

	rel, found, err := parseLatestAtomRelease(resp.Body)
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("decode release feed: %w", err)
	}
	if !found {
		info := UpdateInfo{
			CurrentVersion: current,
			LatestVersion:  current,
			HasUpdate:      false,
			ReleaseURL:     githubReleasesPageURL,
		}
		s.setCachedUpdate(info)
		return info, nil
	}

	latest := cleanVersion(rel.tag)
	releaseURL := cmp.Or(strings.TrimSpace(rel.htmlURL), githubReleasesPageURL)

	info := UpdateInfo{
		CurrentVersion: current,
		LatestVersion:  cmp.Or(latest, current),
		HasUpdate:      isNewerVersion(current, latest),
		ReleaseURL:     releaseURL,
		PublishedAt:    strings.TrimSpace(rel.publishedAt),
		Notes:          strings.TrimSpace(rel.notes),
	}

	if dlBase, ok := releaseDownloadBaseURL(releaseURL, rel.tag); ok {
		info.ChecksumURL = dlBase + "/" + checksumAssetName
		pkgFmt := currentLinuxPackageFormat()
		if assetName, ok := expectedReleaseAssetName(rel.tag, runtime.GOOS, runtime.GOARCH, pkgFmt); ok {
			info.AssetName = assetName
			info.AssetURL = dlBase + "/" + githubAssetURLFilename(assetName)
		}
	}

	s.setCachedUpdate(info)
	return info, nil
}

// parseLatestAtomRelease 解析 GitHub Releases Atom Feed，并在所有有效 SemVer 条目中挑选版本号最高的 Release。
func parseLatestAtomRelease(payload []byte) (releaseRecord, bool, error) {
	var feed atomFeed
	if err := xml.Unmarshal(payload, &feed); err != nil {
		return releaseRecord{}, false, err
	}

	var best releaseRecord
	found := false
	for _, entry := range feed.Entries {
		htmlURL := entryAlternateHref(entry.Links)
		tag := extractReleaseTag(htmlURL, entry.Title)
		if tag == "" {
			continue
		}
		if _, ok := parseSemver(tag); !ok {
			continue
		}
		if !found || isNewerVersion(best.tag, tag) {
			best = releaseRecord{
				tag:         tag,
				htmlURL:     htmlURL,
				publishedAt: strings.TrimSpace(entry.Updated),
				notes:       strings.TrimSpace(entry.Content),
			}
			found = true
		}
	}
	return best, found, nil
}

func entryAlternateHref(links []atomLink) string {
	for _, link := range links {
		href := strings.TrimSpace(link.Href)
		if href == "" {
			continue
		}
		if link.Rel == "" || strings.EqualFold(link.Rel, "alternate") {
			return href
		}
	}
	return ""
}

func extractReleaseTag(htmlURL, title string) string {
	if htmlURL != "" {
		if parsed, err := url.Parse(htmlURL); err == nil {
			const marker = "/releases/tag/"
			if idx := strings.Index(parsed.Path, marker); idx >= 0 {
				rawTag := strings.Trim(parsed.Path[idx+len(marker):], "/")
				if decoded, decErr := url.PathUnescape(rawTag); decErr == nil && decoded != "" {
					return strings.TrimSpace(decoded)
				}
				if rawTag != "" {
					return strings.TrimSpace(rawTag)
				}
			}
		}
	}
	return strings.TrimSpace(title)
}

func releaseDownloadBaseURL(releaseURL, tag string) (string, bool) {
	const tagMarker = "/releases/tag/"
	if idx := strings.Index(releaseURL, tagMarker); idx >= 0 {
		prefix := releaseURL[:idx]
		cleanTag := strings.TrimSpace(tag)
		if cleanTag == "" {
			return "", false
		}
		return prefix + "/releases/download/" + path.Clean(cleanTag), true
	}
	return "", false
}

// detectLinuxPackageFormat 根据系统中可用的包管理器判断 Linux 安装包格式；仅存在 rpm 且不存在 dpkg 时返回 "rpm"，否则返回 "deb"。
func detectLinuxPackageFormat(lookPath func(string) (string, error)) string {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	_, dpkgErr := lookPath("dpkg")
	_, rpmErr := lookPath("rpm")
	if rpmErr == nil && dpkgErr != nil {
		return "rpm"
	}
	return "deb"
}

func currentLinuxPackageFormat() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return detectLinuxPackageFormat(exec.LookPath)
}

func expectedReleaseAssetName(tag, goos, goarch, linuxPkgFormat string) (string, bool) {
	cleanTag := strings.TrimSpace(tag)
	if cleanTag == "" {
		return "", false
	}
	switch goos + "/" + goarch {
	case "darwin/arm64":
		return fmt.Sprintf("kite-%s-darwin-arm64.dmg", cleanTag), true
	case "darwin/amd64":
		return fmt.Sprintf("kite-%s-darwin-amd64.dmg", cleanTag), true
	case "windows/amd64":
		return fmt.Sprintf("kite-%s-windows-amd64-setup.exe", cleanTag), true
	case "windows/arm64":
		return fmt.Sprintf("kite-%s-windows-arm64-setup.exe", cleanTag), true
	case "linux/amd64", "linux/arm64":
		ext := "deb"
		if linuxPkgFormat == "rpm" {
			ext = "rpm"
		}
		return fmt.Sprintf("kite-%s-linux-%s.%s", cleanTag, goarch, ext), true
	default:
		return "", false
	}
}

// githubAssetURLFilename 将文件名中的波浪号替换为点号，匹配 GitHub Releases 上传 .deb 资产时的文件名规范化规则。
func githubAssetURLFilename(name string) string {
	return strings.ReplaceAll(strings.TrimSpace(name), "~", ".")
}

// StartUpdateScheduler 按持久化间隔在后台定期检查新版本并缓存结果，直至 ctx 取消退出。
func (s *KiteService) StartUpdateScheduler(ctx context.Context) {
	if !waitContextDelay(ctx, updateSchedulerInitialDelay) {
		return
	}
	s.runScheduledUpdateCheck(ctx)

	for {
		interval := s.updateCheckInterval()
		if !waitContextDelay(ctx, interval) {
			return
		}
		s.runScheduledUpdateCheck(ctx)
	}
}

func (s *KiteService) runScheduledUpdateCheck(ctx context.Context) {
	st, err := s.store.State()
	if err != nil || !st.AutoCheckUpdateEnabled() {
		return
	}

	checkCtx, cancel := context.WithTimeout(ctx, updateSchedulerCheckTimeout)
	defer cancel()

	coreRunning := false
	if status, statusErr := s.ipc.Status(checkCtx); statusErr == nil && status.Running {
		coreRunning = true
	}

	info, err := s.CheckUpdate(checkCtx, coreRunning)
	if err != nil {
		s.logger.WarnContext(checkCtx, "scheduled update check", slog.Any("err", err))
		return
	}
	if info.HasUpdate {
		s.notifyStateChanged()
	}
}

func (s *KiteService) updateCheckInterval() time.Duration {
	hours := 6
	if st, err := s.store.State(); err == nil && st.UpdateIntervalHours > 0 {
		hours = st.UpdateIntervalHours
	}
	return time.Duration(hours) * time.Hour
}

func (s *KiteService) setCachedUpdate(info UpdateInfo) {
	copied := info
	s.updateMu.Lock()
	s.latestUpdate = &copied
	s.updateMu.Unlock()
}

func (s *KiteService) cachedUpdate() *UpdateInfo {
	s.updateMu.RLock()
	cached := s.latestUpdate
	s.updateMu.RUnlock()
	if cached == nil {
		return nil
	}
	copied := *cached
	return &copied
}

func waitContextDelay(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// InstallUpdate 下载当前平台对应的最新安装包并执行强制 SHA-256 校验，通过后拉起平台安装器并触发应用退出重启。
func (s *KiteService) InstallUpdate(ctx context.Context, useProxy bool) error {
	info, err := s.CheckUpdate(ctx, useProxy)
	if err != nil {
		return err
	}
	if !info.HasUpdate {
		return ErrNoUpdateAvailable
	}
	if info.AssetURL == "" || info.AssetName == "" {
		return ErrReleaseAssetNotFound
	}
	if info.ChecksumURL == "" {
		return ErrChecksumNotFound
	}

	st, err := s.store.State()
	if err != nil {
		return fmt.Errorf("read profile state: %w", err)
	}
	proxyURL := s.proxyURLForMode(st, useProxy)

	httpClient, err := buildUpdateHTTPClient(s.updateHTTPClient, proxyURL, updateDownloadTimeout)
	if err != nil {
		return fmt.Errorf("configure update http client: %w", err)
	}

	if err := os.MkdirAll(os.TempDir(), 0o700); err != nil {
		return fmt.Errorf("ensure update temp dir: %w", err)
	}
	tmpDir, err := os.MkdirTemp("", "kite-update-*")
	if err != nil {
		return fmt.Errorf("create update temp dir: %w", err)
	}
	keepTempDir := false
	defer func() {
		if !keepTempDir {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	dlCtx, cancel := context.WithTimeout(ctx, updateDownloadTimeout)
	defer cancel()

	// 先拉取 SHA256SUMS.txt，从中解析当前平台精确资产文件名与摘要，再下载并强制校验安装包。
	sumsContent, err := downloadBytes(dlCtx, httpClient, info.ChecksumURL, maxChecksumBytes)
	if err != nil {
		return fmt.Errorf("download checksum manifest: %w", err)
	}

	assetName, err := selectAssetFromChecksums(sumsContent, runtime.GOOS, runtime.GOARCH, currentLinuxPackageFormat())
	if err != nil {
		return err
	}

	dlBase := strings.TrimSuffix(info.ChecksumURL, "/"+checksumAssetName)
	assetURL := dlBase + "/" + githubAssetURLFilename(assetName)
	assetBase := filepath.Base(assetName)
	installerPath := filepath.Join(tmpDir, assetBase)

	if err := downloadToFile(dlCtx, httpClient, assetURL, installerPath, maxUpdateAssetBytes); err != nil {
		return fmt.Errorf("download update asset: %w", err)
	}

	if err := verifySHA256(installerPath, assetName, sumsContent); err != nil {
		return err
	}

	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}

	if err := s.applyUpdateFn(ctx, installerPath, execPath); err != nil {
		return fmt.Errorf("apply update: %w", err)
	}

	// 安装进程已独立接管临时目录中的安装包，交由安装器完成后清理。
	keepTempDir = true
	s.desktop.Quit()
	return nil
}

// selectAssetFromChecksums 从 SHA256SUMS.txt 清单中按目标系统、架构与包格式优先级匹配对应的安装包文件名。
func selectAssetFromChecksums(sumsContent []byte, goos, goarch, linuxPkgFormat string) (string, error) {
	suffixes, ok := releaseAssetSuffixes(goos, goarch, linuxPkgFormat)
	if !ok {
		return "", fmt.Errorf("platform %s/%s: %w", goos, goarch, ErrUnsupportedOS)
	}

	var names []string
	scanner := bufio.NewScanner(bytes.NewReader(sumsContent))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		names = append(names, name)
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan checksum manifest: %w", err)
	}

	for _, suffix := range suffixes {
		for _, name := range names {
			if strings.HasSuffix(name, suffix) {
				return name, nil
			}
		}
	}
	return "", fmt.Errorf("asset suffixes %q: %w", strings.Join(suffixes, ","), ErrReleaseAssetNotFound)
}

// matchAssetName 判断单个发布文件名是否匹配目标平台、架构与 Linux 包格式。
func matchAssetName(name, goos, goarch, linuxPkgFormat string) bool {
	suffixes, ok := releaseAssetSuffixes(goos, goarch, linuxPkgFormat)
	if !ok {
		return false
	}
	for _, suffix := range suffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func releaseAssetSuffixes(goos, goarch, linuxPkgFormat string) ([]string, bool) {
	switch goos + "/" + goarch {
	case "darwin/arm64":
		return []string{"-darwin-arm64.dmg"}, true
	case "darwin/amd64":
		return []string{"-darwin-amd64.dmg"}, true
	case "windows/amd64":
		return []string{"-windows-amd64-setup.exe"}, true
	case "windows/arm64":
		return []string{"-windows-arm64-setup.exe"}, true
	case "linux/amd64", "linux/arm64":
		ext := "deb"
		if linuxPkgFormat == "rpm" {
			ext = "rpm"
		}
		return []string{
			fmt.Sprintf("-linux-%s.%s", goarch, ext),
			fmt.Sprintf("_%s.%s", goarch, ext),
		}, true
	default:
		return nil, false
	}
}

// verifySHA256 解析 SHA256SUMS.txt 清单并流式计算本地文件摘要，缺失条目或摘要不一致时一律显式报错。
func verifySHA256(filePath, assetName string, sumsContent []byte) error {
	expected, err := lookupExpectedSHA256(assetName, sumsContent)
	if err != nil {
		return err
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open downloaded asset: %w", err)
	}
	defer f.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return fmt.Errorf("hash downloaded asset: %w", err)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expected {
		return fmt.Errorf("verify %s (got %s, want %s): %w", assetName, actual, expected, ErrChecksumMismatch)
	}
	return nil
}

func lookupExpectedSHA256(assetName string, sumsContent []byte) (string, error) {
	target := strings.TrimSpace(assetName)
	scanner := bufio.NewScanner(bytes.NewReader(sumsContent))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name == target {
			return digest, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan checksum manifest: %w", err)
	}
	return "", fmt.Errorf("checksum for %q: %w", target, ErrChecksumNotFound)
}

func buildUpdateHTTPClient(base *http.Client, proxyURL string, timeout time.Duration) (*http.Client, error) {
	trimmedProxy := strings.TrimSpace(proxyURL)
	var proxyFn func(*http.Request) (*url.URL, error)
	if trimmedProxy != "" {
		parsed, err := url.Parse(trimmedProxy)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("parse proxy url %q: %w", trimmedProxy, err)
		}
		proxyFn = http.ProxyURL(parsed)
	}

	src := base
	if src == nil {
		src = &http.Client{Timeout: timeout}
	}

	var baseTransport *http.Transport
	switch tr := src.Transport.(type) {
	case nil:
		defTr, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			baseTransport = defTr.Clone()
		} else {
			baseTransport = &http.Transport{}
		}
	case *http.Transport:
		baseTransport = tr.Clone()
	default:
		if trimmedProxy == "" {
			cloned := *src
			if cloned.Timeout == 0 {
				cloned.Timeout = timeout
			}
			return &cloned, nil
		}
		return nil, errors.New("custom transport does not support proxy override")
	}

	// 显式覆写 Proxy，防止直连模式意外继承环境变量代理。
	baseTransport.Proxy = proxyFn
	cloned := *src
	cloned.Transport = baseTransport
	cloned.Timeout = timeout
	return &cloned, nil
}

func downloadToFile(ctx context.Context, client *http.Client, rawURL, destPath string, maxBytes int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("build download request: %w", err)
	}
	req.Header.Set("User-Agent", "Kite-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected http status %d", resp.StatusCode)
	}

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create destination file: %w", err)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	written, copyErr := io.Copy(out, limited)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("stream asset to disk: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close destination file: %w", closeErr)
	}
	if written > maxBytes {
		return fmt.Errorf("asset size %d > %d: %w", written, maxBytes, ErrUpdateAssetTooLarge)
	}
	return nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build download request: %w", err)
	}
	req.Header.Set("User-Agent", "Kite-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected http status %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response size %d > %d: %w", len(data), maxBytes, ErrUpdateAssetTooLarge)
	}
	return data, nil
}

// OpenReleaseURL 校验链接属于官方 GitHub 仓库前缀后，调用系统默认浏览器打开对应发布页。
func (s *KiteService) OpenReleaseURL(ctx context.Context, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if !isAllowedReleaseURL(trimmed) {
		return fmt.Errorf("open release url %q: %w", rawURL, ErrInvalidReleaseURL)
	}
	if err := s.openURLFn(ctx, trimmed); err != nil {
		return fmt.Errorf("open release url: %w", err)
	}
	return nil
}

func isAllowedReleaseURL(raw string) bool {
	if !strings.HasPrefix(raw, githubRepoURLPrefix) {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return parsed.Scheme == "https" && strings.EqualFold(parsed.Host, "github.com")
}

func openBrowserURL(ctx context.Context, rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", rawURL)
	case "linux":
		cmd = exec.CommandContext(ctx, "xdg-open", rawURL)
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", rawURL)
		hideWindow(cmd)
	default:
		return ErrUnsupportedOS
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}
	return nil
}

func cleanVersion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	return trimmed
}

type semverParts struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semverParts, bool) {
	cleaned := cleanVersion(raw)
	if cleaned == "" {
		return semverParts{}, false
	}
	corePart, prePart, _ := strings.Cut(cleaned, "-")
	corePart, _, _ = strings.Cut(corePart, "+")
	prePart, _, _ = strings.Cut(prePart, "+")
	segments := strings.Split(corePart, ".")
	if len(segments) == 0 || len(segments) > 3 {
		return semverParts{}, false
	}

	nums := [3]int{}
	for i, seg := range segments {
		val, err := strconv.Atoi(seg)
		if err != nil || val < 0 {
			return semverParts{}, false
		}
		nums[i] = val
	}
	return semverParts{
		major: nums[0],
		minor: nums[1],
		patch: nums[2],
		pre:   prePart,
	}, true
}

func isNewerVersion(current, latest string) bool {
	cur, okCur := parseSemver(current)
	lat, okLat := parseSemver(latest)
	if !okCur || !okLat {
		return false
	}
	if lat.major != cur.major {
		return lat.major > cur.major
	}
	if lat.minor != cur.minor {
		return lat.minor > cur.minor
	}
	if lat.patch != cur.patch {
		return lat.patch > cur.patch
	}
	// 同主次修订号下，正式版高于预发布版；双方均为预发布版时按 SemVer 2.0 规则逐段比较。
	if cur.pre == "" && lat.pre == "" {
		return false
	}
	if cur.pre != "" && lat.pre == "" {
		return true
	}
	if cur.pre == "" && lat.pre != "" {
		return false
	}
	return comparePrerelease(lat.pre, cur.pre) > 0
}

// comparePrerelease 按 SemVer 2.0 第 11.4 节比较两个预发布标识符序列。
func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	limit := min(len(aParts), len(bParts))
	for i := range limit {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aErr := strconv.Atoi(aParts[i])
		bNum, bErr := strconv.Atoi(bParts[i])
		aIsNum := aErr == nil && aNum >= 0
		bIsNum := bErr == nil && bNum >= 0
		switch {
		case aIsNum && bIsNum:
			return cmp.Compare(aNum, bNum)
		case aIsNum && !bIsNum:
			// 纯数字标识符优先级低于含字母的标识符。
			return -1
		case !aIsNum && bIsNum:
			return 1
		default:
			return cmp.Compare(aParts[i], bParts[i])
		}
	}
	return cmp.Compare(len(aParts), len(bParts))
}
