package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/rayz2099/kite/internal/subscription"
)

const (
	githubReleasesAPIURL  = "https://api.github.com/repos/rayz2099/kite/releases?per_page=5"
	githubReleasesPageURL = "https://github.com/rayz2099/kite/releases"
	githubRepoURLPrefix   = "https://github.com/rayz2099/kite/"
)

var (
	// ErrInvalidReleaseURL 表示外部请求打开的发布链接不在官方 GitHub 仓库白名单前缀内。
	ErrInvalidReleaseURL = errors.New("app: invalid release url")
	// ErrUnsupportedOS 表示当前操作系统未适配默认浏览器拉起命令。
	ErrUnsupportedOS = errors.New("app: unsupported operating system")
)

type githubReleasePayload struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
}

// CheckUpdate 查询 GitHub Releases 最新版本（含预发布版本）并与当前版本号做 SemVer 对比；支持直连或经由本地代理拉取。
func (s *KiteService) CheckUpdate(ctx context.Context, useProxy bool) (UpdateInfo, error) {
	st, err := s.store.State()
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("read profile state: %w", err)
	}

	proxyURL := s.proxyURLForMode(st, useProxy)
	payload, err := s.fetcher.FetchWithProxy(ctx, s.updateAPIURL, proxyURL)
	if err != nil {
		var statusErr *subscription.HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			// 仓库尚未发布任何 Release 时按无更新处理，避免向用户误报异常错误。
			return UpdateInfo{
				CurrentVersion: cleanVersion(s.version),
				LatestVersion:  cleanVersion(s.version),
				HasUpdate:      false,
				ReleaseURL:     githubReleasesPageURL,
			}, nil
		}
		return UpdateInfo{}, fmt.Errorf("check update: %w", err)
	}

	var releases []githubReleasePayload
	if err := json.Unmarshal(payload, &releases); err != nil {
		return UpdateInfo{}, fmt.Errorf("decode release metadata: %w", err)
	}

	var rel githubReleasePayload
	found := false
	for _, candidate := range releases {
		if candidate.Draft {
			continue
		}
		rel = candidate
		found = true
		break
	}
	current := cleanVersion(s.version)
	if !found {
		return UpdateInfo{
			CurrentVersion: current,
			LatestVersion:  current,
			HasUpdate:      false,
			ReleaseURL:     githubReleasesPageURL,
		}, nil
	}

	latest := cleanVersion(rel.TagName)
	releaseURL := cmp.Or(strings.TrimSpace(rel.HTMLURL), githubReleasesPageURL)

	return UpdateInfo{
		CurrentVersion: current,
		LatestVersion:  cmp.Or(latest, current),
		HasUpdate:      isNewerVersion(current, latest),
		ReleaseURL:     releaseURL,
		PublishedAt:    strings.TrimSpace(rel.PublishedAt),
		Notes:          strings.TrimSpace(rel.Body),
	}, nil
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
