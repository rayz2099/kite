package app

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/rayz2099/kite/internal/dns"
	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/rule"
	"github.com/rayz2099/kite/internal/ruleset"
)

const (
	ruleSetSchedulerProxyTimeout  = 3 * time.Second
	ruleSetSchedulerReloadTimeout = 10 * time.Second
)

// GetRuleConfig 读取已持久化的 Kite 分流规则配置，首次启动时返回默认预设。
func (s *KiteService) GetRuleConfig(_ context.Context) (rule.Config, error) {
	cfg, err := s.ruleStore.Load()
	if err != nil {
		return rule.Config{}, fmt.Errorf("load rule config: %w", err)
	}
	return cfg, nil
}

// UpdateRuleConfig 校验并持久化 Kite 分流规则配置；若 Core 运行中且当前激活订阅启用了 Kite 规则，则自动热重载生效。
func (s *KiteService) UpdateRuleConfig(ctx context.Context, cfg rule.Config) (rule.Config, error) {
	saved, err := s.ruleStore.Save(cfg)
	if err != nil {
		return rule.Config{}, fmt.Errorf("save rule config: %w", err)
	}
	if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
		return rule.Config{}, err
	}
	s.notifyStateChanged()
	return saved, nil
}

// ResetRuleConfig 将 Kite 分流规则配置恢复为内置默认值，并在需要时热重载运行中的 Core。
func (s *KiteService) ResetRuleConfig(ctx context.Context) (rule.Config, error) {
	return s.UpdateRuleConfig(ctx, rule.DefaultConfig())
}

// GetDNSConfig 读取已持久化的 Kite 分流 DNS 配置，首次启动时返回默认 DoH 上游配置。
func (s *KiteService) GetDNSConfig(_ context.Context) (dns.Config, error) {
	cfg, err := s.dnsStore.Load()
	if err != nil {
		return dns.Config{}, fmt.Errorf("load dns config: %w", err)
	}
	return cfg, nil
}

// UpdateDNSConfig 校验并持久化 Kite 分流 DNS 配置；若 Core 运行中且当前激活订阅启用了 Kite 规则，则自动热重载生效。
func (s *KiteService) UpdateDNSConfig(ctx context.Context, cfg dns.Config) (dns.Config, error) {
	saved, err := s.dnsStore.Save(cfg)
	if err != nil {
		return dns.Config{}, fmt.Errorf("save dns config: %w", err)
	}
	if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
		return dns.Config{}, err
	}
	s.notifyStateChanged()
	return saved, nil
}

// ResetDNSConfig 将 Kite 分流 DNS 配置恢复为内置默认值，并在需要时热重载运行中的 Core。
func (s *KiteService) ResetDNSConfig(ctx context.Context) (dns.Config, error) {
	return s.UpdateDNSConfig(ctx, dns.DefaultConfig())
}

// GetRuleSetState 返回规则集同步配置以及所有内置与自定义规则集的缓存状态。
func (s *KiteService) GetRuleSetState(_ context.Context) (RuleSetState, error) {
	return s.currentRuleSetState(), nil
}

// UpdateRuleSetConfig 校验并持久化规则集同步设置；当代理出口、上游地址或自定义规则集变更时热重载运行中的 Core。
func (s *KiteService) UpdateRuleSetConfig(ctx context.Context, cfg ruleset.Config) (RuleSetState, error) {
	prevCfg := s.ruleSetMgr.Config()
	if err := s.ruleSetMgr.SaveConfig(cfg); err != nil {
		return RuleSetState{}, fmt.Errorf("save ruleset config: %w", err)
	}
	nextCfg := s.ruleSetMgr.Config()
	needsReload := prevCfg.UseProxy != nextCfg.UseProxy ||
		prevCfg.UpstreamBaseURL != nextCfg.UpstreamBaseURL ||
		!slices.Equal(prevCfg.Custom, nextCfg.Custom)
	if needsReload {
		if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
			return RuleSetState{}, err
		}
	}
	s.notifyStateChanged()
	return s.currentRuleSetState(), nil
}

// SyncRuleSets 立即同步所有内置与已启用的远程自定义规则集；仅当配置开启代理且 Core 运行中时经由本地代理拉取，否则直连。
func (s *KiteService) SyncRuleSets(ctx context.Context) (RuleSetSyncSummary, error) {
	cfg := s.ruleSetMgr.Config()
	proxyURL := ""
	if cfg.UseProxy {
		proxyURL = s.activeLocalProxyURL(ctx)
	}

	res, err := s.ruleSetMgr.SyncAll(ctx, proxyURL)
	if err != nil {
		return RuleSetSyncSummary{}, fmt.Errorf("sync rulesets: %w", err)
	}
	if res.Succeeded > 0 {
		if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
			return RuleSetSyncSummary{}, err
		}
	}
	s.notifyStateChanged()
	return RuleSetSyncSummary{
		Result: res,
		State:  s.currentRuleSetState(),
	}, nil
}

// AddCustomRuleSet 新增用户自定义规则集并在需要时热重载运行中的 Core。
func (s *KiteService) AddCustomRuleSet(ctx context.Context, cs ruleset.CustomRuleSet) (RuleSetState, error) {
	if err := s.ruleSetMgr.AddCustom(cs); err != nil {
		return RuleSetState{}, fmt.Errorf("add custom ruleset: %w", err)
	}
	if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
		return RuleSetState{}, err
	}
	s.notifyStateChanged()
	return s.currentRuleSetState(), nil
}

// DeleteCustomRuleSet 删除指定 Tag 的自定义规则集及其本地缓存，并在需要时热重载运行中的 Core。
func (s *KiteService) DeleteCustomRuleSet(ctx context.Context, tag string) (RuleSetState, error) {
	if err := s.ruleSetMgr.DeleteCustom(tag); err != nil {
		return RuleSetState{}, fmt.Errorf("delete custom ruleset: %w", err)
	}
	if err := s.reloadActiveIfUsingKiteRules(ctx); err != nil {
		return RuleSetState{}, err
	}
	s.notifyStateChanged()
	return s.currentRuleSetState(), nil
}

// StartRuleSetScheduler 启动规则集后台自动同步调度器，并在 ctx 取消时等待其干净退出。
func (s *KiteService) StartRuleSetScheduler(ctx context.Context) {
	proxyURLFn := func() string {
		checkCtx, cancel := context.WithTimeout(ctx, ruleSetSchedulerProxyTimeout)
		defer cancel()
		return s.activeLocalProxyURL(checkCtx)
	}
	onSynced := func() {
		reloadCtx, cancel := context.WithTimeout(ctx, ruleSetSchedulerReloadTimeout)
		defer cancel()
		if err := s.reloadActiveIfUsingKiteRules(reloadCtx); err != nil {
			s.logger.WarnContext(reloadCtx, "reload core after scheduled ruleset sync", slog.Any("err", err))
		}
		s.notifyStateChanged()
	}

	s.ruleSetMgr.StartScheduler(ctx, proxyURLFn, onSynced)
	<-ctx.Done()
	_ = s.ruleSetMgr.Close()
}

func (s *KiteService) currentRuleSetState() RuleSetState {
	items := s.ruleSetMgr.ListStatus()
	if items == nil {
		items = []ruleset.ItemStatus{}
	}
	return RuleSetState{
		Config: s.ruleSetMgr.Config(),
		Items:  items,
	}
}

func (s *KiteService) activeLocalProxyURL(ctx context.Context) string {
	status, err := s.ipc.Status(ctx)
	if err != nil || !status.Running {
		return ""
	}
	st, err := s.store.State()
	if err != nil {
		return ""
	}
	return s.proxyURLForMode(st, true)
}

func (s *KiteService) attachKiteRuleInputs(opts *profile.SynthOptions) error {
	ruleCfg, err := s.ruleStore.Load()
	if err != nil {
		return fmt.Errorf("load rule config: %w", err)
	}
	dnsCfg, err := s.dnsStore.Load()
	if err != nil {
		return fmt.Errorf("load dns config: %w", err)
	}

	neededBuiltins := rule.RequiredBuiltinRuleSets(ruleCfg)
	rsEntries := s.ruleSetMgr.SingBoxRuleSets(neededBuiltins)

	rsCfg := s.ruleSetMgr.Config()
	customRefs := make([]rule.CustomRuleSetRef, 0, len(rsCfg.Custom))
	for _, cs := range rsCfg.Custom {
		if !cs.Enabled {
			continue
		}
		customRefs = append(customRefs, rule.CustomRuleSetRef{
			Tag:    cs.Tag,
			Action: cs.Action,
		})
	}

	opts.UseKiteRules = true
	opts.RuleConfig = &ruleCfg
	opts.DNSConfig = &dnsCfg
	opts.RuleSets = rsEntries
	opts.CustomRuleSetRefs = customRefs
	return nil
}

func (s *KiteService) subscriptionUsesKiteRules(profileID string) bool {
	if profileID == "" {
		return false
	}
	subs, err := s.store.ListSubscriptions()
	if err != nil {
		return false
	}
	for _, sub := range subs {
		if sub.ID == profileID {
			return sub.UsesKiteRules()
		}
	}
	return false
}

// reloadActiveIfUsingKiteRules 仅在 Core 运行中且当前激活订阅启用了 Kite 规则接管时热重载配置，避免干扰用户原生 sing-box 配置。
func (s *KiteService) reloadActiveIfUsingKiteRules(ctx context.Context) error {
	st, err := s.store.State()
	if err != nil {
		return fmt.Errorf("read profile state: %w", err)
	}
	if st.ActiveProfileID == "" || !s.subscriptionUsesKiteRules(st.ActiveProfileID) {
		return nil
	}
	return s.reloadActiveProfileIfRunning(ctx)
}

func (s *KiteService) reloadActiveProfileIfRunning(ctx context.Context) error {
	st, err := s.store.State()
	if err != nil {
		return fmt.Errorf("read profile state: %w", err)
	}
	if st.ActiveProfileID == "" {
		return nil
	}

	helperStatus, statusErr := s.ipc.Status(ctx)
	if statusErr != nil || !helperStatus.Running {
		return nil
	}

	canonicalBytes, err := s.store.ReadApplied(st.ActiveProfileID)
	if err != nil {
		return fmt.Errorf("read applied profile: %w", err)
	}
	runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, st)
	if err != nil {
		return err
	}
	if err := s.validateWithHelper(ctx, runtimeConfig); err != nil {
		return fmt.Errorf("validate updated profile: %w", err)
	}
	req := ipcReloadRequest(st.ActiveProfileID, runtimeConfig)
	if err := s.ipc.ReloadCore(ctx, req); err != nil {
		return fmt.Errorf("reload core: %w", err)
	}
	return s.syncModeToHelper(ctx, st.Mode)
}
