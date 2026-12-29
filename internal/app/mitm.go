package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rayz2099/kite/internal/ipc"
	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/profile"
)

// MITMStatus 聚合本地持久化抓包配置、Root CA 信任状态、运行中 Core 引擎状态与移动端引导服务信息。
type MITMStatus struct {
	Enabled       bool                `json:"enabled"`
	Paused        bool                `json:"paused"`
	CoreRunning   bool                `json:"coreRunning"`
	SkipMediaBody bool                `json:"skipMediaBody"`
	CACertPath    string              `json:"caCertPath"`
	CAFingerprint string              `json:"caFingerprint"`
	CATrusted     bool                `json:"caTrusted"`
	Scopes        []mitm.Scope        `json:"scopes"`
	DerivedScopes []mitm.Scope        `json:"derivedScopes"`
	Groups        []mitm.Group        `json:"groups"`
	Rewrites      []mitm.RewriteRule  `json:"rewrites"`
	CaptureCount  int                 `json:"captureCount"`
	Onboarding    mitm.OnboardingInfo `json:"onboarding"`
}

// Close 释放应用服务持有的局域网临时端口与本地 HTTP MCP 服务等资源。
func (s *KiteService) Close(ctx context.Context) error {
	var firstErr error
	if s.mitmOnboarding != nil {
		if err := s.mitmOnboarding.Stop(ctx); err != nil {
			firstErr = err
		}
	}
	if s.agentHTTP != nil {
		if err := s.agentHTTP.Stop(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *KiteService) attachMITMConfig(opts *profile.SynthOptions) error {
	if s.mitmStore == nil || s.mitmCA == nil {
		return nil
	}
	if err := s.mitmCA.Ensure(); err != nil {
		return fmt.Errorf("ensure mitm root ca: %w", err)
	}
	cfg, err := s.mitmStore.Load()
	if err != nil {
		return fmt.Errorf("load mitm config: %w", err)
	}
	_, _, allScopes := mitm.EffectiveScopes(cfg)
	opts.MITM = &profile.MITMSynthConfig{
		CertificatePath: s.mitmCA.CertPath(),
		KeyPath:         s.mitmCA.KeyPath(),
		Enabled:         cfg.Enabled,
		MaxBodyBytes:    cfg.MaxBodyBytes,
		SkipMediaBody:   cfg.ShouldSkipMediaBody(),
		ScopeRestricted: mitm.IsScopeRestricted(cfg),
		Scopes:          allScopes,
		Rewrites:        mitm.EffectiveRewrites(cfg),
	}
	return nil
}

func (s *KiteService) syncRunningMITM(ctx context.Context, cfg mitm.Config) error {
	st, err := s.ipc.Status(ctx)
	if err != nil || !st.Running {
		return nil
	}
	_, _, allScopes := mitm.EffectiveScopes(cfg)
	syncErr := s.ipc.SyncMITMState(ctx, ipc.MITMSyncStateRequest{
		Scopes:          allScopes,
		Rewrites:        mitm.EffectiveRewrites(cfg),
		SkipMediaBody:   cfg.ShouldSkipMediaBody(),
		ScopeRestricted: mitm.IsScopeRestricted(cfg),
	})
	if syncErr != nil {
		var apiErr *ipc.APIError
		if errors.As(syncErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return fmt.Errorf("kite-helper is outdated and does not support atomic MITM sync; please reinstall/upgrade helper: %w", syncErr)
		}
		return syncErr
	}
	return nil
}

func (s *KiteService) rollbackMITMConfig(prev mitm.Config, opErr error) error {
	if _, rbErr := s.mitmStore.Save(prev); rbErr != nil {
		return fmt.Errorf("%w (rollback failed: %v)", opErr, rbErr)
	}
	return opErr
}

// GetMITMStatus 返回当前 MITM 解密开关、抓包范围、Root CA 信任状态与内存抓包数量。
func (s *KiteService) GetMITMStatus(ctx context.Context) (MITMStatus, error) {
	cfg, err := s.mitmStore.Load()
	if err != nil {
		return MITMStatus{}, fmt.Errorf("load mitm config: %w", err)
	}
	if err := s.mitmCA.Ensure(); err != nil {
		return MITMStatus{}, fmt.Errorf("ensure mitm ca: %w", err)
	}
	fp, err := s.mitmCA.FingerprintSHA256()
	if err != nil {
		return MITMStatus{}, fmt.Errorf("read mitm ca fingerprint: %w", err)
	}
	certPath := s.mitmCA.CertPath()
	trusted := mitm.IsCATrusted(ctx, certPath)
	_, derivedScopes, _ := mitm.EffectiveScopes(cfg)

	out := MITMStatus{
		Enabled:       cfg.Enabled,
		SkipMediaBody: cfg.ShouldSkipMediaBody(),
		CACertPath:    certPath,
		CAFingerprint: fp,
		CATrusted:     trusted,
		Scopes:        cfg.Scopes,
		DerivedScopes: derivedScopes,
		Groups:        cfg.Groups,
		Rewrites:      cfg.Rewrites,
		Onboarding:    s.mitmOnboarding.Info(),
	}

	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		out.CoreRunning = true
		if live, err := s.ipc.MITMStatus(ctx); err == nil {
			out.Enabled = live.Enabled
			out.Paused = live.Paused
			out.CaptureCount = live.CaptureCount
		}
	}
	if out.Scopes == nil {
		out.Scopes = []mitm.Scope{}
	}
	if out.DerivedScopes == nil {
		out.DerivedScopes = []mitm.Scope{}
	}
	if out.Groups == nil {
		out.Groups = []mitm.Group{}
	}
	if out.Rewrites == nil {
		out.Rewrites = []mitm.RewriteRule{}
	}
	return out, nil
}

// SetMITMEnabled 持久化 HTTPS/HTTP 解密总开关；Core 运行中时优先热更新，否则等待下次启动生效。
func (s *KiteService) SetMITMEnabled(ctx context.Context, enabled bool) (MITMStatus, error) {
	s.mitmMu.Lock()
	prev, err := s.mitmStore.Load()
	if err != nil {
		s.mitmMu.Unlock()
		return MITMStatus{}, fmt.Errorf("load mitm config: %w", err)
	}
	if _, err := s.mitmStore.SetEnabled(enabled); err != nil {
		s.mitmMu.Unlock()
		return MITMStatus{}, fmt.Errorf("save mitm enabled: %w", err)
	}

	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		if err := s.ipc.SetMITMEnabled(ctx, ipc.MITMToggleRequest{Enabled: enabled}); err != nil {
			rbErr := s.rollbackMITMConfig(prev, fmt.Errorf("toggle running mitm: %w", err))
			s.mitmMu.Unlock()
			return MITMStatus{}, rbErr
		}
	}
	s.mitmMu.Unlock()

	s.notifyStateChanged()
	return s.GetMITMStatus(ctx)
}

// SetMITMPaused 暂停或恢复向内存抓包缓冲区追加新事件。
func (s *KiteService) SetMITMPaused(ctx context.Context, paused bool) (MITMStatus, error) {
	if err := s.ipc.SetMITMPaused(ctx, ipc.MITMToggleRequest{Enabled: paused}); err != nil {
		return MITMStatus{}, fmt.Errorf("set mitm paused: %w", err)
	}
	return s.GetMITMStatus(ctx)
}

// mutateMITM 在互斥锁下串行化「读取旧快照 -> 落盘更新 -> 原子热同步 -> 失败回滚」完整事务。
func (s *KiteService) mutateMITM(
	ctx context.Context,
	op string,
	apply func() (mitm.Config, error),
) (MITMStatus, error) {
	s.mitmMu.Lock()
	prev, err := s.mitmStore.Load()
	if err != nil {
		s.mitmMu.Unlock()
		return MITMStatus{}, fmt.Errorf("load mitm config: %w", err)
	}
	cfg, err := apply()
	if err != nil {
		s.mitmMu.Unlock()
		return MITMStatus{}, fmt.Errorf("%s: %w", op, err)
	}
	if err := s.syncRunningMITM(ctx, cfg); err != nil {
		rbErr := s.rollbackMITMConfig(prev, fmt.Errorf("sync %s: %w", op, err))
		s.mitmMu.Unlock()
		return MITMStatus{}, rbErr
	}
	s.mitmMu.Unlock()

	s.notifyStateChanged()
	return s.GetMITMStatus(ctx)
}

// AddMITMScope 校验并持久化一条抓包范围；Core 运行中时同步热加载到内存引擎。
func (s *KiteService) AddMITMScope(ctx context.Context, scope mitm.Scope) (MITMStatus, error) {
	return s.mutateMITM(ctx, "add mitm scope", func() (mitm.Config, error) {
		return s.mitmStore.AddScope(scope)
	})
}

// RemoveMITMScope 移除指定 ID 的抓包范围；Core 运行中时同步热卸载。
func (s *KiteService) RemoveMITMScope(ctx context.Context, id string) (MITMStatus, error) {
	return s.mutateMITM(ctx, "remove mitm scope", func() (mitm.Config, error) {
		return s.mitmStore.RemoveScope(id)
	})
}

// SetMITMSkipMediaBody 切换是否跳过图片/视频等静态媒体 Body 缓冲并热同步运行中的 Core。
func (s *KiteService) SetMITMSkipMediaBody(ctx context.Context, skip bool) (MITMStatus, error) {
	return s.mutateMITM(ctx, "set mitm skip_media_body", func() (mitm.Config, error) {
		return s.mitmStore.SetSkipMediaBody(skip)
	})
}

// AddMITMGroup 新增并持久化一个场景分组，并热同步其推导域名与子规则。
func (s *KiteService) AddMITMGroup(ctx context.Context, group mitm.Group) (MITMStatus, error) {
	return s.mutateMITM(ctx, "add mitm group", func() (mitm.Config, error) {
		return s.mitmStore.AddGroup(group)
	})
}

// UpdateMITMGroup 更新指定 ID 的场景分组并热同步运行中的 Core。
func (s *KiteService) UpdateMITMGroup(ctx context.Context, group mitm.Group) (MITMStatus, error) {
	return s.mutateMITM(ctx, "update mitm group", func() (mitm.Config, error) {
		return s.mitmStore.UpdateGroup(group)
	})
}

// RemoveMITMGroup 移除指定分组（停用分组下的子规则同步关闭）并热同步运行中的 Core。
func (s *KiteService) RemoveMITMGroup(ctx context.Context, id string) (MITMStatus, error) {
	return s.mutateMITM(ctx, "remove mitm group", func() (mitm.Config, error) {
		return s.mitmStore.RemoveGroup(id)
	})
}

// ToggleMITMGroup 一键切换场景分组启停，并同步刷新自动推导的 MITM Scope 与 Rewrite。
func (s *KiteService) ToggleMITMGroup(ctx context.Context, id string, enabled bool) (MITMStatus, error) {
	return s.mutateMITM(ctx, "toggle mitm group", func() (mitm.Config, error) {
		cfg, _, err := s.mitmStore.ToggleGroup(id, enabled)
		return cfg, err
	})
}

// AddMITMRewrite 新增并持久化一条 HTTP 重写规则；Core 运行中时同步生效范围与规则。
func (s *KiteService) AddMITMRewrite(ctx context.Context, rule mitm.RewriteRule) (MITMStatus, error) {
	return s.mutateMITM(ctx, "add mitm rewrite", func() (mitm.Config, error) {
		return s.mitmStore.AddRewrite(rule)
	})
}

// UpdateMITMRewrite 校验并更新现有 HTTP 重写规则；Core 运行中时同步热更新。
func (s *KiteService) UpdateMITMRewrite(ctx context.Context, rule mitm.RewriteRule) (MITMStatus, error) {
	return s.mutateMITM(ctx, "update mitm rewrite", func() (mitm.Config, error) {
		return s.mitmStore.UpdateRewrite(rule)
	})
}

// RemoveMITMRewrite 按 ID 移除 HTTP 重写规则；Core 运行中时同步热卸载。
func (s *KiteService) RemoveMITMRewrite(ctx context.Context, id string) (MITMStatus, error) {
	return s.mutateMITM(ctx, "remove mitm rewrite", func() (mitm.Config, error) {
		return s.mitmStore.RemoveRewrite(id)
	})
}

// ToggleMITMRewrite 切换指定 ID 重写规则的启用态并热同步运行中的 Core。
func (s *KiteService) ToggleMITMRewrite(ctx context.Context, id string, enabled bool) (MITMStatus, error) {
	return s.mutateMITM(ctx, "toggle mitm rewrite", func() (mitm.Config, error) {
		cfg, _, err := s.mitmStore.ToggleRewrite(id, enabled)
		return cfg, err
	})
}

// InstallMITMCA 确保 Root CA 存在并将其安装至当前操作系统的用户/系统受信任根证书库。
func (s *KiteService) InstallMITMCA(ctx context.Context) (MITMStatus, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return MITMStatus{}, fmt.Errorf("ensure mitm ca: %w", err)
	}
	if err := mitm.InstallCATrust(ctx, s.mitmCA.CertPath()); err != nil {
		return MITMStatus{}, fmt.Errorf("install mitm ca trust: %w", err)
	}
	s.notifyStateChanged()
	return s.GetMITMStatus(ctx)
}

// ExportMITMCACertPEM 返回 Root CA 的 PEM 编码证书文本，供手动分发或备份使用。
func (s *KiteService) ExportMITMCACertPEM(_ context.Context) (string, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return "", fmt.Errorf("ensure mitm ca: %w", err)
	}
	pemBytes, err := s.mitmCA.CertPEM()
	if err != nil {
		return "", fmt.Errorf("read mitm ca pem: %w", err)
	}
	return string(pemBytes), nil
}

// MITMCAExportResult 封装按格式导出的 Root CA 或 Android 接入产物字节与建议文件名。
type MITMCAExportResult struct {
	Format   string `json:"format"`
	Filename string `json:"filename"`
	Data     []byte `json:"data"`
}

// ExportMITMCACert 按指定格式导出 Root CA 或 Android 接入产物，返回内容字节与建议文件名。
func (s *KiteService) ExportMITMCACert(_ context.Context, format string) (MITMCAExportResult, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return MITMCAExportResult{}, fmt.Errorf("ensure mitm ca: %w", err)
	}
	norm := strings.ToLower(strings.TrimSpace(format))
	if norm == "" {
		norm = "pem"
	}
	switch norm {
	case "pem":
		data, err := s.mitmCA.CertPEM()
		if err != nil {
			return MITMCAExportResult{}, fmt.Errorf("read mitm ca pem: %w", err)
		}
		return MITMCAExportResult{Format: norm, Filename: "kite-ca.pem", Data: data}, nil
	case "der", "crt":
		data, err := s.mitmCA.CertDER()
		if err != nil {
			return MITMCAExportResult{}, fmt.Errorf("read mitm ca der: %w", err)
		}
		return MITMCAExportResult{Format: norm, Filename: "kite-ca.crt", Data: data}, nil
	case "android-sys":
		pemBytes, err := s.mitmCA.CertPEM()
		if err != nil {
			return MITMCAExportResult{}, fmt.Errorf("read mitm ca pem: %w", err)
		}
		hash, err := s.mitmCA.AndroidSystemHash()
		if err != nil {
			return MITMCAExportResult{}, err
		}
		return MITMCAExportResult{Format: norm, Filename: hash + ".0", Data: pemBytes}, nil
	case "android-nsc":
		return MITMCAExportResult{Format: norm, Filename: "network_security_config.xml", Data: mitm.BuildAndroidNetworkSecurityConfig()}, nil
	case "magisk-zip":
		pemBytes, err := s.mitmCA.CertPEM()
		if err != nil {
			return MITMCAExportResult{}, fmt.Errorf("read mitm ca pem: %w", err)
		}
		hash, err := s.mitmCA.AndroidSystemHash()
		if err != nil {
			return MITMCAExportResult{}, err
		}
		data, err := mitm.BuildAndroidMagiskModuleZip(pemBytes, hash)
		if err != nil {
			return MITMCAExportResult{}, err
		}
		return MITMCAExportResult{Format: norm, Filename: "kite-root-ca-magisk.zip", Data: data}, nil
	default:
		return MITMCAExportResult{}, fmt.Errorf("unsupported ca export format %q (want pem|der|android-sys|android-nsc|magisk-zip): %w", format, ErrInvalidConfig)
	}
}

// ListAndroidMITMDevices 扫描当前 ADB 连接的 Android 设备及其代理/系统 CA 状态。
func (s *KiteService) ListAndroidMITMDevices(ctx context.Context) ([]mitm.AndroidDevice, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return nil, fmt.Errorf("ensure mitm ca: %w", err)
	}
	return mitm.ListAndroidDevices(ctx, s.mitmCA)
}

// SetupAndroidMITM 自动填充当前 Kite 监听端口与局域网 IP 后，通过 ADB 配置代理与系统 CA 注入。
func (s *KiteService) SetupAndroidMITM(ctx context.Context, opts mitm.AndroidSetupOptions) (mitm.AndroidSetupResult, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return mitm.AndroidSetupResult{}, fmt.Errorf("ensure mitm ca: %w", err)
	}
	if opts.ProxyPort <= 0 {
		st, err := s.store.State()
		if err != nil {
			return mitm.AndroidSetupResult{}, fmt.Errorf("read profile state: %w", err)
		}
		opts.ProxyPort = cmp.Or(st.MixedPort, profile.DefaultMixedPort)
	}
	if strings.EqualFold(strings.TrimSpace(opts.Mode), "lan") && strings.TrimSpace(opts.ProxyHost) == "" {
		lanIPs := mitm.DetectLANIPs()
		if len(lanIPs) == 0 {
			return mitm.AndroidSetupResult{}, fmt.Errorf("no LAN IPv4 address detected for lan mode: %w", ErrInvalidConfig)
		}
		opts.ProxyHost = lanIPs[0]
	}
	return mitm.SetupAndroidDevice(ctx, s.mitmCA, opts)
}

// CleanupAndroidMITM 清除目标 Android 设备的全局代理与 Kite 建立的 adb reverse 映射。
func (s *KiteService) CleanupAndroidMITM(ctx context.Context, serial string) error {
	st, err := s.store.State()
	if err != nil {
		return fmt.Errorf("read profile state: %w", err)
	}
	proxyPort := cmp.Or(st.MixedPort, profile.DefaultMixedPort)
	return mitm.CleanupAndroidDevice(ctx, serial, proxyPort)
}

// PatchAndroidMITMAPK 反编译指定 Android APK、注入信任 Kite Root CA 的网络安全配置并用 Kite 调试密钥重签名。
func (s *KiteService) PatchAndroidMITMAPK(ctx context.Context, opts mitm.AndroidPatchAPKOptions) (mitm.AndroidPatchAPKResult, error) {
	if err := s.mitmCA.Ensure(); err != nil {
		return mitm.AndroidPatchAPKResult{}, fmt.Errorf("ensure mitm ca: %w", err)
	}
	keystorePath := filepath.Join(filepath.Dir(s.mitmCA.CertPath()), "android-debug.jks")
	return mitm.PatchAndroidAPK(ctx, s.mitmCA, keystorePath, opts)
}

// StartMITMOnboarding 启动局域网证书引导 HTTP 服务并返回二维码接入 URL 与代理端口提示。
func (s *KiteService) StartMITMOnboarding(_ context.Context) (mitm.OnboardingInfo, error) {
	st, err := s.store.State()
	if err != nil {
		return mitm.OnboardingInfo{}, fmt.Errorf("read profile state: %w", err)
	}
	proxyPort := cmp.Or(st.MixedPort, profile.DefaultMixedPort)
	return s.mitmOnboarding.Start(proxyPort)
}

// StopMITMOnboarding 关闭局域网移动端证书分发 HTTP 服务，释放临时端口。
func (s *KiteService) StopMITMOnboarding(ctx context.Context) error {
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.mitmOnboarding.Stop(stopCtx)
}

// ListMITMCaptures 查询运行中 Core 内存抓包摘要与三栏树统计（进程 / 设备 IP / 域名）。
func (s *KiteService) ListMITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	return s.ipc.MITMCaptures(ctx, filter)
}

// GetMITMCaptureDetail 按条目 ID 读取含解压后明文 Request/Response 的完整抓包记录。
func (s *KiteService) GetMITMCaptureDetail(ctx context.Context, id string) (mitm.Entry, error) {
	if strings.TrimSpace(id) == "" {
		return mitm.Entry{}, fmt.Errorf("%w: capture id is required", ErrInvalidConfig)
	}
	return s.ipc.MITMCaptureDetail(ctx, ipc.MITMCaptureDetailRequest{ID: id})
}

// ClearMITMCaptures 清空运行中 Core 的内存抓包缓冲区。
func (s *KiteService) ClearMITMCaptures(ctx context.Context) error {
	return s.ipc.ClearMITMCaptures(ctx)
}

// ExportMITMCURL 将指定 ID 的抓包记录格式化为可直接执行的单行 curl 命令。
func (s *KiteService) ExportMITMCURL(ctx context.Context, id string) (string, error) {
	entry, err := s.GetMITMCaptureDetail(ctx, id)
	if err != nil {
		return "", err
	}
	return mitm.FormatCURL(entry), nil
}

// ExportMITMHAR 按筛选条件将内存抓包导出为标准 HAR 1.2 JSON 文本。
func (s *KiteService) ExportMITMHAR(ctx context.Context, filter mitm.CaptureFilter) (string, error) {
	entries, err := s.ipc.MITMExportEntries(ctx, filter)
	if err != nil {
		return "", err
	}
	harBytes, err := mitm.ExportHAR(entries, s.version)
	if err != nil {
		return "", fmt.Errorf("export har: %w", err)
	}
	return string(harBytes), nil
}

// SaveMITMHAR 弹出系统原生保存对话框（默认预填带时间戳的 .har 文件名），并将筛选后的抓包结果写入用户选定路径。
func (s *KiteService) SaveMITMHAR(ctx context.Context, filter mitm.CaptureFilter) (string, error) {
	defaultName := fmt.Sprintf("kite-capture-%s.har", time.Now().Format("20060102-150405"))
	path, err := s.desktop.SaveFile(ctx, "Export HAR", defaultName, "HTTP Archive (*.har)", []string{"har"})
	if err != nil {
		return "", fmt.Errorf("choose har save path: %w", err)
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	if !strings.HasSuffix(strings.ToLower(path), ".har") {
		path += ".har"
	}
	harText, err := s.ExportMITMHAR(ctx, filter)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(harText), 0o644); err != nil {
		return "", fmt.Errorf("write har file: %w", err)
	}
	return path, nil
}

// GetMITMProcessIcons 根据进程名与可执行路径映射批量解析 macOS 系统应用图标，返回 PNG Data URL 映射。
func (s *KiteService) GetMITMProcessIcons(ctx context.Context, targets map[string]string) map[string]string {
	return mitm.ResolveAppIcons(ctx, targets)
}
