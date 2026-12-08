package app

import (
	"cmp"
	"context"
	"fmt"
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
	CACertPath    string              `json:"caCertPath"`
	CAFingerprint string              `json:"caFingerprint"`
	CATrusted     bool                `json:"caTrusted"`
	Scopes        []mitm.Scope        `json:"scopes"`
	CaptureCount  int                 `json:"captureCount"`
	Onboarding    mitm.OnboardingInfo `json:"onboarding"`
}

// Close 释放应用服务持有的局域网临时端口等资源（如移动端 CA 引导 HTTP 服务）。
func (s *KiteService) Close(ctx context.Context) error {
	if s.mitmOnboarding != nil {
		return s.mitmOnboarding.Stop(ctx)
	}
	return nil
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
	opts.MITM = &profile.MITMSynthConfig{
		CertificatePath: s.mitmCA.CertPath(),
		KeyPath:         s.mitmCA.KeyPath(),
		Enabled:         cfg.Enabled,
		MaxBodyBytes:    cfg.MaxBodyBytes,
		Scopes:          cfg.Scopes,
	}
	return nil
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

	out := MITMStatus{
		Enabled:       cfg.Enabled,
		CACertPath:    certPath,
		CAFingerprint: fp,
		CATrusted:     trusted,
		Scopes:        cfg.Scopes,
		Onboarding:    s.mitmOnboarding.Info(),
	}

	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		out.CoreRunning = true
		if live, err := s.ipc.MITMStatus(ctx); err == nil {
			out.Enabled = live.Enabled
			out.Paused = live.Paused
			out.Scopes = live.Scopes
			out.CaptureCount = live.CaptureCount
		}
	}
	if out.Scopes == nil {
		out.Scopes = []mitm.Scope{}
	}
	return out, nil
}

// SetMITMEnabled 持久化 HTTPS/HTTP 解密总开关；Core 运行中时优先热更新，否则等待下次启动生效。
func (s *KiteService) SetMITMEnabled(ctx context.Context, enabled bool) (MITMStatus, error) {
	prev, err := s.mitmStore.Load()
	if err != nil {
		return MITMStatus{}, fmt.Errorf("load mitm config: %w", err)
	}
	if _, err := s.mitmStore.SetEnabled(enabled); err != nil {
		return MITMStatus{}, fmt.Errorf("save mitm enabled: %w", err)
	}

	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		if err := s.ipc.SetMITMEnabled(ctx, ipc.MITMToggleRequest{Enabled: enabled}); err != nil {
			_, _ = s.mitmStore.SetEnabled(prev.Enabled)
			return MITMStatus{}, fmt.Errorf("toggle running mitm: %w", err)
		}
	}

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

// AddMITMScope 校验并持久化一条抓包范围；Core 运行中时同步热加载到内存引擎。
func (s *KiteService) AddMITMScope(ctx context.Context, scope mitm.Scope) (MITMStatus, error) {
	if _, err := s.mitmStore.AddScope(scope); err != nil {
		return MITMStatus{}, fmt.Errorf("save mitm scope: %w", err)
	}
	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		if err := s.ipc.AddMITMScope(ctx, scope); err != nil {
			_, _ = s.mitmStore.RemoveScope(scope.ID)
			return MITMStatus{}, fmt.Errorf("apply mitm scope to core: %w", err)
		}
	}

	s.notifyStateChanged()
	return s.GetMITMStatus(ctx)
}

// RemoveMITMScope 移除指定 ID 的抓包范围；Core 运行中时同步热卸载。
func (s *KiteService) RemoveMITMScope(ctx context.Context, id string) (MITMStatus, error) {
	prev, err := s.mitmStore.Load()
	if err != nil {
		return MITMStatus{}, fmt.Errorf("load mitm config: %w", err)
	}
	if _, err := s.mitmStore.RemoveScope(id); err != nil {
		return MITMStatus{}, fmt.Errorf("remove mitm scope: %w", err)
	}
	if st, err := s.ipc.Status(ctx); err == nil && st.Running {
		if err := s.ipc.RemoveMITMScope(ctx, ipc.MITMRemoveScopeRequest{ID: id}); err != nil {
			_, _ = s.mitmStore.Save(prev)
			return MITMStatus{}, fmt.Errorf("remove mitm scope from core: %w", err)
		}
	}

	s.notifyStateChanged()
	return s.GetMITMStatus(ctx)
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
