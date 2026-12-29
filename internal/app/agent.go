package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rayz2099/kite/internal/agent"
	"github.com/rayz2099/kite/internal/mitm"
	"github.com/rayz2099/kite/internal/rule"
)

// AgentStatus 聚合本地 Agent 接入配置、HTTP MCP 监听状态、stdio 启动命令与外部客户端 Skill 安装状态。
type AgentStatus struct {
	Config       agent.Config        `json:"config"`
	HTTPRunning  bool                `json:"httpRunning"`
	HTTPEndpoint string              `json:"httpEndpoint"`
	StdioCommand string              `json:"stdioCommand"`
	SkillTargets []agent.SkillTarget `json:"skillTargets"`
}

// UpdateAgentConfigRequest 描述设置页 Agent 接入配置的分字段更新请求。
type UpdateAgentConfigRequest struct {
	HTTPEnabled   *bool `json:"httpEnabled,omitempty"`
	HTTPPort      *int  `json:"httpPort,omitempty"`
	ReadOnly      *bool `json:"readOnly,omitempty"`
	RedactHeaders *bool `json:"redactHeaders,omitempty"`
	MaxBodyBytes  *int  `json:"maxBodyBytes,omitempty"`
}

// NewMCPServer 构造绑定当前 KiteService 的标准 MCP 服务端，供 kite-cli mcp 与内置 HTTP 服务共用。
func (s *KiteService) NewMCPServer() (*agent.MCPServer, error) {
	return agent.NewMCPServer(agentBackend{svc: s}, s.loadAgentConfig)
}

// StartAgentHTTPAuto 在桌面端就绪后按持久化开关自动启动本地 127.0.0.1 HTTP MCP 服务（CLI 进程不调用）。
func (s *KiteService) StartAgentHTTPAuto(ctx context.Context) {
	if s.agentHTTP == nil || s.agentStore == nil {
		return
	}
	cfg, err := s.loadAgentConfig()
	if err != nil {
		s.logger.WarnContext(ctx, "load agent config", "err", err)
		return
	}
	if !cfg.HTTPEnabled {
		return
	}
	if err := s.syncAgentHTTPServer(ctx, cfg); err != nil {
		s.logger.WarnContext(ctx, "start local mcp http server", "err", err)
	}
}

// GetAgentStatus 返回 Agent 接入配置、HTTP MCP 服务态、stdio 命令与各大客户端的 Skill 检测状态。
func (s *KiteService) GetAgentStatus(_ context.Context) (AgentStatus, error) {
	cfg, err := s.loadAgentConfig()
	if err != nil {
		return AgentStatus{}, err
	}
	return s.buildAgentStatus(cfg), nil
}

// UpdateAgentConfig 校验并持久化 Agent 配置，同时按开关与端口热启停本地 HTTP MCP 服务。
func (s *KiteService) UpdateAgentConfig(ctx context.Context, req UpdateAgentConfigRequest) (AgentStatus, error) {
	prev, err := s.loadAgentConfig()
	if err != nil {
		return AgentStatus{}, err
	}
	next := prev
	if req.HTTPEnabled != nil {
		next.HTTPEnabled = *req.HTTPEnabled
	}
	if req.HTTPPort != nil {
		next.HTTPPort = *req.HTTPPort
	}
	if req.ReadOnly != nil {
		next.ReadOnly = *req.ReadOnly
	}
	if req.RedactHeaders != nil {
		next.RedactHeaders = *req.RedactHeaders
	}
	if req.MaxBodyBytes != nil {
		next.MaxBodyBytes = *req.MaxBodyBytes
	}

	saved, err := s.agentStore.Save(next)
	if err != nil {
		return AgentStatus{}, err
	}
	s.setCachedAgentToken(saved.AuthToken)

	if err := s.syncAgentHTTPServer(ctx, saved); err != nil {
		_, _ = s.agentStore.Save(prev)
		s.setCachedAgentToken(prev.AuthToken)
		return AgentStatus{}, err
	}

	s.notifyStateChanged()
	return s.buildAgentStatus(saved), nil
}

// RotateAgentToken 生成新的 HTTP MCP Bearer Token 并立即生效。
func (s *KiteService) RotateAgentToken(_ context.Context) (AgentStatus, error) {
	cfg, err := s.agentStore.RotateToken()
	if err != nil {
		return AgentStatus{}, err
	}
	s.setCachedAgentToken(cfg.AuthToken)
	s.notifyStateChanged()
	return s.buildAgentStatus(cfg), nil
}

// InstallAgentSkill 将内置 Kite SKILL.md 安装或更新到目标外部 Agent 目录。
func (s *KiteService) InstallAgentSkill(ctx context.Context, targetID string) (AgentStatus, error) {
	if _, err := agent.InstallSkill("", targetID); err != nil {
		return AgentStatus{}, err
	}
	return s.GetAgentStatus(ctx)
}

// UninstallAgentSkill 从目标外部 Agent 目录移除 Kite SKILL.md。
func (s *KiteService) UninstallAgentSkill(ctx context.Context, targetID string) (AgentStatus, error) {
	if _, err := agent.UninstallSkill("", targetID); err != nil {
		return AgentStatus{}, err
	}
	return s.GetAgentStatus(ctx)
}

func (s *KiteService) loadAgentConfig() (agent.Config, error) {
	cfg, err := s.agentStore.Load()
	if err != nil {
		return agent.Config{}, fmt.Errorf("load agent config: %w", err)
	}
	s.setCachedAgentToken(cfg.AuthToken)
	return cfg, nil
}

func (s *KiteService) setCachedAgentToken(token string) {
	s.agentTokenMu.Lock()
	s.agentTokenCached = token
	s.agentTokenMu.Unlock()
}

func (s *KiteService) currentAgentToken() string {
	s.agentTokenMu.RLock()
	tok := s.agentTokenCached
	s.agentTokenMu.RUnlock()
	if tok != "" {
		return tok
	}
	if s.agentStore != nil {
		if cfg, err := s.agentStore.Load(); err == nil {
			s.setCachedAgentToken(cfg.AuthToken)
			return cfg.AuthToken
		}
	}
	return ""
}

func (s *KiteService) syncAgentHTTPServer(ctx context.Context, cfg agent.Config) error {
	if s.agentHTTP == nil {
		return nil
	}
	s.agentHTTPMu.Lock()
	defer s.agentHTTPMu.Unlock()

	if !cfg.HTTPEnabled {
		return s.agentHTTP.Stop(ctx)
	}
	return s.agentHTTP.Start(cfg.HTTPPort)
}

func (s *KiteService) buildAgentStatus(cfg agent.Config) AgentStatus {
	httpRunning := false
	httpEndpoint := fmt.Sprintf("http://127.0.0.1:%d/mcp", cfg.HTTPPort)
	if s.agentHTTP != nil && s.agentHTTP.Running() {
		httpRunning = true
		if ep := s.agentHTTP.Endpoint(); ep != "" {
			httpEndpoint = ep
		}
	}
	return AgentStatus{
		Config:       cfg,
		HTTPRunning:  httpRunning,
		HTTPEndpoint: httpEndpoint,
		StdioCommand: resolveCLIStdioCommand(),
		SkillTargets: agent.ListSkillTargets(""),
	}
}

func resolveCLIStdioCommand() string {
	for _, bin := range []string{"kite-cli", "kite"} {
		if found, err := exec.LookPath(bin); err == nil && found != "" {
			return found
		}
	}
	if execPath, err := os.Executable(); err == nil && execPath != "" {
		sibling := filepath.Join(filepath.Dir(execPath), "kite-cli")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling
		}
		if strings.HasSuffix(execPath, "/Contents/MacOS/Kite") {
			return execPath
		}
	}
	return "kite-cli"
}

type agentBackend struct {
	svc *KiteService
}

var _ agent.Backend = agentBackend{}

func (b agentBackend) Version() string {
	return b.svc.version
}

func (b agentBackend) Status(ctx context.Context) (agent.StatusSnapshot, error) {
	coreSt, err := b.svc.currentCoreStatus(ctx)
	if err != nil {
		return agent.StatusSnapshot{}, err
	}
	settings, err := b.svc.GetSettings(ctx)
	if err != nil {
		return agent.StatusSnapshot{}, err
	}
	return agent.StatusSnapshot{
		Version:            b.svc.version,
		Running:            coreSt.Running,
		HelperInstalled:    coreSt.HelperInstalled,
		HelperRunning:      coreSt.HelperRunning,
		Mode:               coreSt.Mode,
		TUNEnabled:         coreSt.TUNEnabled,
		SystemProxyEnabled: coreSt.SystemProxyEnabled,
		AllowLAN:           settings.AllowLAN,
		MixedPort:          settings.MixedPort,
		LANIPs:             settings.LANIPs,
		VPNCompat:          settings.VPNCompat,
		ActiveProfileName:  coreSt.ActiveProfileName,
	}, nil
}

func (b agentBackend) SetCoreRunning(ctx context.Context, running bool) (agent.StatusSnapshot, error) {
	if running {
		if _, err := b.svc.StartCore(ctx); err != nil {
			return agent.StatusSnapshot{}, err
		}
	} else {
		if _, err := b.svc.StopCore(ctx); err != nil {
			return agent.StatusSnapshot{}, err
		}
	}
	return b.Status(ctx)
}

func (b agentBackend) SetMode(ctx context.Context, mode string) (agent.StatusSnapshot, error) {
	if _, err := b.svc.SetMode(ctx, mode); err != nil {
		return agent.StatusSnapshot{}, err
	}
	return b.Status(ctx)
}

func (b agentBackend) SetAllowLAN(ctx context.Context, enabled bool) (agent.StatusSnapshot, error) {
	if _, err := b.svc.UpdateSettings(ctx, UpdateSettingsRequest{AllowLAN: &enabled}); err != nil {
		return agent.StatusSnapshot{}, err
	}
	return b.Status(ctx)
}

func (b agentBackend) Activity(ctx context.Context) (agent.ActivitySummary, error) {
	snap, err := b.svc.Activity(ctx)
	if err != nil {
		return agent.ActivitySummary{}, err
	}
	return agent.ActivitySummary{
		Running:           snap.Running,
		UploadRate:        snap.UploadRate,
		DownloadRate:      snap.DownloadRate,
		TotalUpload:       snap.TotalUpload,
		TotalDownload:     snap.TotalDownload,
		ActiveConnections: snap.ActiveConnections,
	}, nil
}

func (b agentBackend) PolicyGroups(ctx context.Context) ([]agent.PolicyGroupInfo, error) {
	groups, err := b.svc.PolicyGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]agent.PolicyGroupInfo, 0, len(groups))
	for _, g := range groups {
		out = append(out, agent.PolicyGroupInfo{
			Tag:       g.Tag,
			Type:      g.Type,
			Now:       g.Now,
			All:       g.All,
			Latencies: g.Latencies,
		})
	}
	return out, nil
}

func (b agentBackend) SelectOutbound(ctx context.Context, group, outbound string) error {
	return b.svc.SelectOutbound(ctx, group, outbound)
}

func (b agentBackend) TestGroupLatency(ctx context.Context, group string) (map[string]uint16, error) {
	return b.svc.URLTestGroup(ctx, group)
}

func (b agentBackend) RuleConfig(ctx context.Context) (rule.Config, error) {
	return b.svc.GetRuleConfig(ctx)
}

func (b agentBackend) UpdateRuleConfig(ctx context.Context, cfg rule.Config) (rule.Config, error) {
	return b.svc.UpdateRuleConfig(ctx, cfg)
}

func (b agentBackend) MatchRoute(ctx context.Context, target string, port uint16, network string) (agent.RouteDiagResult, error) {
	res, err := b.svc.MatchRoute(ctx, strings.TrimSpace(target), port, network)
	if err != nil {
		return agent.RouteDiagResult{}, err
	}
	return agent.RouteDiagResult{
		Target:      res.Target,
		Host:        res.Host,
		Port:        res.Port,
		Network:     res.Network,
		Mode:        res.Mode,
		MatchedRule: res.MatchedRule,
		Action:      res.Action,
		Outbound:    res.Outbound,
		Chain:       res.Chain,
		ResolvedIPs: res.ResolvedIPs,
		DNSError:    res.DNSError,
		ElapsedMs:   res.ElapsedMs,
	}, nil
}

func mapMITMStatusToSnapshot(st MITMStatus) agent.MITMSnapshot {
	return agent.MITMSnapshot{
		Enabled:       st.Enabled,
		Paused:        st.Paused,
		CoreRunning:   st.CoreRunning,
		SkipMediaBody: st.SkipMediaBody,
		CACertPath:    st.CACertPath,
		CAFingerprint: st.CAFingerprint,
		CATrusted:     st.CATrusted,
		Scopes:        st.Scopes,
		DerivedScopes: st.DerivedScopes,
		Groups:        st.Groups,
		Rewrites:      st.Rewrites,
		CaptureCount:  st.CaptureCount,
		Onboarding:    st.Onboarding,
	}
}

func (b agentBackend) MITMStatus(ctx context.Context) (agent.MITMSnapshot, error) {
	st, err := b.svc.GetMITMStatus(ctx)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) SetMITMEnabled(ctx context.Context, enabled bool) (agent.MITMSnapshot, error) {
	st, err := b.svc.SetMITMEnabled(ctx, enabled)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) SetMITMPaused(ctx context.Context, paused bool) (agent.MITMSnapshot, error) {
	st, err := b.svc.SetMITMPaused(ctx, paused)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) SetMITMSkipMediaBody(ctx context.Context, skip bool) (agent.MITMSnapshot, error) {
	st, err := b.svc.SetMITMSkipMediaBody(ctx, skip)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) AddMITMGroup(ctx context.Context, g mitm.Group) (agent.MITMSnapshot, error) {
	st, err := b.svc.AddMITMGroup(ctx, g)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) UpdateMITMGroup(ctx context.Context, g mitm.Group) (agent.MITMSnapshot, error) {
	st, err := b.svc.UpdateMITMGroup(ctx, g)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) RemoveMITMGroup(ctx context.Context, id string) (agent.MITMSnapshot, error) {
	st, err := b.svc.RemoveMITMGroup(ctx, id)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) ToggleMITMGroup(ctx context.Context, id string, enabled bool) (agent.MITMSnapshot, error) {
	st, err := b.svc.ToggleMITMGroup(ctx, id, enabled)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) ClearMITMCaptures(ctx context.Context) error {
	return b.svc.ClearMITMCaptures(ctx)
}

func (b agentBackend) ListMITMCaptures(ctx context.Context, filter mitm.CaptureFilter) (mitm.CaptureListResult, error) {
	return b.svc.ListMITMCaptures(ctx, filter)
}

func (b agentBackend) GetMITMCaptureDetail(ctx context.Context, id string) (mitm.Entry, error) {
	return b.svc.GetMITMCaptureDetail(ctx, id)
}

func (b agentBackend) ExportMITMCURL(ctx context.Context, id string) (string, error) {
	return b.svc.ExportMITMCURL(ctx, id)
}

func (b agentBackend) ExportMITMHAR(ctx context.Context, filter mitm.CaptureFilter) (string, error) {
	return b.svc.ExportMITMHAR(ctx, filter)
}

func (b agentBackend) AddMITMScope(ctx context.Context, scope mitm.Scope) (agent.MITMSnapshot, error) {
	st, err := b.svc.AddMITMScope(ctx, scope)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) RemoveMITMScope(ctx context.Context, id string) (agent.MITMSnapshot, error) {
	st, err := b.svc.RemoveMITMScope(ctx, id)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) AddMITMRewrite(ctx context.Context, r mitm.RewriteRule) (agent.MITMSnapshot, error) {
	st, err := b.svc.AddMITMRewrite(ctx, r)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) UpdateMITMRewrite(ctx context.Context, r mitm.RewriteRule) (agent.MITMSnapshot, error) {
	st, err := b.svc.UpdateMITMRewrite(ctx, r)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) RemoveMITMRewrite(ctx context.Context, id string) (agent.MITMSnapshot, error) {
	st, err := b.svc.RemoveMITMRewrite(ctx, id)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) ToggleMITMRewrite(ctx context.Context, id string, enabled bool) (agent.MITMSnapshot, error) {
	st, err := b.svc.ToggleMITMRewrite(ctx, id, enabled)
	if err != nil {
		return agent.MITMSnapshot{}, err
	}
	return mapMITMStatusToSnapshot(st), nil
}

func (b agentBackend) StartMITMOnboarding(ctx context.Context) (mitm.OnboardingInfo, error) {
	return b.svc.StartMITMOnboarding(ctx)
}

func (b agentBackend) StopMITMOnboarding(ctx context.Context) error {
	return b.svc.StopMITMOnboarding(ctx)
}

func (b agentBackend) ListAndroidMITMDevices(ctx context.Context) ([]mitm.AndroidDevice, error) {
	return b.svc.ListAndroidMITMDevices(ctx)
}

func (b agentBackend) SetupAndroidMITM(ctx context.Context, opts mitm.AndroidSetupOptions) (mitm.AndroidSetupResult, error) {
	return b.svc.SetupAndroidMITM(ctx, opts)
}

func (b agentBackend) CleanupAndroidMITM(ctx context.Context, serial string) error {
	return b.svc.CleanupAndroidMITM(ctx, serial)
}

func (b agentBackend) PatchAndroidMITMAPK(ctx context.Context, opts mitm.AndroidPatchAPKOptions) (mitm.AndroidPatchAPKResult, error) {
	return b.svc.PatchAndroidMITMAPK(ctx, opts)
}
