package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/rayz2099/kite/internal/profile"
	"github.com/rayz2099/kite/internal/subscription"
)

// ListSubscriptions 列出全部订阅源及其 Draft/Applied 状态。
func (s *KiteService) ListSubscriptions(_ context.Context) ([]SubscriptionItem, error) {
	items, _, err := s.loadSubscriptionsWithState()
	if err != nil {
		return nil, err
	}
	return items, nil
}

// AddSubscription 新增远程 HTTP(S) 或本地文件订阅源，立即读取转换并写入 Draft，全程不中断运行中的 Core。
func (s *KiteService) AddSubscription(
	ctx context.Context,
	name, rawSource, format string,
	useProxy bool,
	excludePattern string,
) (SubscriptionItem, error) {
	parsedFormat, err := parseSubscriptionFormat(format)
	if err != nil {
		return SubscriptionItem{}, err
	}
	trimmedExclude := strings.TrimSpace(excludePattern)
	if err := subscription.ValidateExcludePattern(trimmedExclude); err != nil {
		return SubscriptionItem{}, fmt.Errorf("validate exclude pattern: %w", err)
	}

	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}

	trimmedName := strings.TrimSpace(name)
	trimmedSource := strings.TrimSpace(rawSource)

	var (
		storedSource string
		sourceKind   string
		storedProxy  bool
		rawPayload   []byte
		userInfo     *subscription.UserInfo
	)
	if subscription.IsLocalSource(trimmedSource) {
		absPath, normErr := subscription.NormalizeLocalPath(trimmedSource)
		if normErr != nil {
			return SubscriptionItem{}, fmt.Errorf("normalize local subscription path: %w", normErr)
		}
		payload, readErr := subscription.ReadLocalFile(absPath)
		if readErr != nil {
			return SubscriptionItem{}, fmt.Errorf("read local subscription: %w", readErr)
		}
		storedSource = absPath
		sourceKind = profile.SourceKindFile
		storedProxy = false
		rawPayload = payload
	} else {
		fetchOpts := subscription.FetchOptions{
			URL:       trimmedSource,
			ProxyURL:  s.proxyURLForMode(st, useProxy),
			UserAgent: subscription.UserAgentForFormat(parsedFormat),
		}
		resp, fetchErr := s.fetcher.FetchWithOptions(ctx, fetchOpts)
		if fetchErr != nil {
			return SubscriptionItem{}, fmt.Errorf("fetch subscription: %w", fetchErr)
		}
		storedSource = trimmedSource
		sourceKind = profile.SourceKindURL
		storedProxy = useProxy
		rawPayload = resp.Body
		userInfo = resp.UserInfo
	}

	parseOpts := subscription.ParseOptions{ExcludePattern: trimmedExclude}
	parsed, err := subscription.ParseWithOptions(trimmedName, parsedFormat, rawPayload, parseOpts)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("parse subscription: %w", err)
	}

	// Draft 与 Applied 始终持久化包含完整 tun-in 的 canonical 配置，运行时再按 TUN 开关派生。
	isMinimalSingBox := parsed.Format == subscription.FormatSingBox && profile.IsMinimalSingBoxConfig(parsed.NativeConfig)
	useKiteRules := parsed.Format != subscription.FormatSingBox || isMinimalSingBox
	configJSON, err := s.synthesizeParsed(parsed, true, useKiteRules)
	if err != nil {
		return SubscriptionItem{}, err
	}

	now := time.Now().UTC()
	sub := profile.Subscription{
		Name:           trimmedName,
		URL:            storedSource,
		SourceKind:     sourceKind,
		Format:         string(parsed.Format),
		UseProxy:       storedProxy,
		ExcludePattern: trimmedExclude,
		NodeCount:      countParsedNodes(parsed),
		UpdatedAt:      now,
	}
	if isMinimalSingBox {
		enabled := true
		sub.UseKiteRules = &enabled
	}
	if userInfo != nil {
		sub.UploadBytes = userInfo.Upload
		sub.DownloadBytes = userInfo.Download
		sub.TotalBytes = userInfo.Total
		sub.ExpireUnix = userInfo.Expire
	}
	saved, err := s.store.AddSubscription(sub)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("add subscription: %w", err)
	}

	if err := s.store.SaveDraft(saved.ID, configJSON); err != nil {
		_ = s.store.DeleteSubscription(saved.ID)
		return SubscriptionItem{}, fmt.Errorf("save initial draft: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(saved, st.ActiveProfileID), nil
}

// UpdateSubscription 编辑已有订阅源的名称、来源地址、格式、代理偏好与节点排除正则；本地文件源会立即校验并刷新 Draft。
func (s *KiteService) UpdateSubscription(
	ctx context.Context,
	id, name, rawSource, format string,
	useProxy bool,
	excludePattern string,
) (SubscriptionItem, error) {
	if err := ctx.Err(); err != nil {
		return SubscriptionItem{}, fmt.Errorf("update subscription: %w", err)
	}

	trimmedID := strings.TrimSpace(id)
	if trimmedID == "" {
		return SubscriptionItem{}, fmt.Errorf("update subscription: %w", profile.ErrInvalidID)
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return SubscriptionItem{}, fmt.Errorf("update subscription: empty name: %w", profile.ErrInvalidConfig)
	}
	trimmedSource := strings.TrimSpace(rawSource)
	if trimmedSource == "" {
		return SubscriptionItem{}, fmt.Errorf("update subscription: empty source: %w", subscription.ErrInvalidURL)
	}
	parsedFormat, err := parseSubscriptionFormat(format)
	if err != nil {
		return SubscriptionItem{}, err
	}
	trimmedExclude := strings.TrimSpace(excludePattern)
	if err := subscription.ValidateExcludePattern(trimmedExclude); err != nil {
		return SubscriptionItem{}, fmt.Errorf("validate exclude pattern: %w", err)
	}

	existingSub, st, err := s.findSubscription(trimmedID)
	if err != nil {
		return SubscriptionItem{}, err
	}

	if subscription.IsLocalSource(trimmedSource) {
		absPath, normErr := subscription.NormalizeLocalPath(trimmedSource)
		if normErr != nil {
			return SubscriptionItem{}, fmt.Errorf("normalize local subscription path: %w", normErr)
		}
		rawPayload, readErr := subscription.ReadLocalFile(absPath)
		if readErr != nil {
			return SubscriptionItem{}, fmt.Errorf("read local subscription: %w", readErr)
		}

		parseOpts := subscription.ParseOptions{ExcludePattern: trimmedExclude}
		parsed, parseErr := subscription.ParseWithOptions(trimmedName, parsedFormat, rawPayload, parseOpts)
		if parseErr != nil {
			return SubscriptionItem{}, fmt.Errorf("parse subscription: %w", parseErr)
		}

		// 本地文件编辑后立即生成 canonical Draft，保持与 AddSubscription 一致且不中断运行中的 Core。
		nextSub := existingSub
		nextSub.Format = string(parsed.Format)
		autoEnableKiteRules := parsed.Format == subscription.FormatSingBox &&
			profile.IsMinimalSingBoxConfig(parsed.NativeConfig) &&
			existingSub.UseKiteRules == nil
		useKiteRules := nextSub.UsesKiteRules() || autoEnableKiteRules
		configJSON, synthErr := s.synthesizeParsed(parsed, true, useKiteRules)
		if synthErr != nil {
			return SubscriptionItem{}, synthErr
		}

		patch := profile.SubscriptionConfigPatch{
			Name:           trimmedName,
			URL:            absPath,
			SourceKind:     profile.SourceKindFile,
			Format:         string(parsed.Format),
			UseProxy:       false,
			ExcludePattern: trimmedExclude,
		}
		if _, err := s.store.UpdateSubscriptionConfig(trimmedID, patch); err != nil {
			return SubscriptionItem{}, fmt.Errorf("update subscription config: %w", err)
		}
		if autoEnableKiteRules {
			if _, err := s.store.SetSubscriptionKiteRules(trimmedID, true); err != nil {
				return SubscriptionItem{}, fmt.Errorf("auto-enable kite rules: %w", err)
			}
		}
		if err := s.store.SaveDraft(trimmedID, configJSON); err != nil {
			return SubscriptionItem{}, fmt.Errorf("save updated draft: %w", err)
		}

		now := time.Now().UTC()
		nodeCount := countParsedNodes(parsed)
		updated, err := s.store.UpdateSubscriptionMeta(trimmedID, nodeCount, now, "")
		if err != nil {
			return SubscriptionItem{}, fmt.Errorf("update subscription metadata: %w", err)
		}

		s.notifyStateChanged()
		return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
	}

	if err := validateRemoteSubscriptionURL(trimmedSource); err != nil {
		return SubscriptionItem{}, err
	}

	patch := profile.SubscriptionConfigPatch{
		Name:           trimmedName,
		URL:            trimmedSource,
		SourceKind:     profile.SourceKindURL,
		Format:         string(parsedFormat),
		UseProxy:       useProxy,
		ExcludePattern: trimmedExclude,
	}
	updated, err := s.store.UpdateSubscriptionConfig(trimmedID, patch)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("update subscription config: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// DeleteSubscription 删除订阅源及其关联的 Draft/Applied 配置。
func (s *KiteService) DeleteSubscription(_ context.Context, id string) error {
	if err := s.store.DeleteSubscription(id); err != nil {
		return fmt.Errorf("delete subscription: %w", err)
	}

	s.notifyStateChanged()
	return nil
}

// SetSubscriptionProxy 持久化切换指定订阅源的拉取模式（直连或走本地代理）。
func (s *KiteService) SetSubscriptionProxy(_ context.Context, id string, useProxy bool) (SubscriptionItem, error) {
	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}
	updated, err := s.store.SetSubscriptionProxy(id, useProxy)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("set subscription proxy: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// SetSubscriptionKiteRules 切换指定订阅源是否由 Kite 接管分流规则与分流 DNS；若为当前激活订阅且 Core 正在运行，则热重载生效。
func (s *KiteService) SetSubscriptionKiteRules(ctx context.Context, id string, enabled bool) (SubscriptionItem, error) {
	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}
	updated, err := s.store.SetSubscriptionKiteRules(id, enabled)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("set subscription kite rules: %w", err)
	}

	if st.ActiveProfileID == updated.ID {
		if err := s.reloadActiveProfileIfRunning(ctx); err != nil {
			return SubscriptionItem{}, err
		}
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// UpdateSubscriptionFilter 校验并持久化指定订阅源的自定义节点排除正则。
func (s *KiteService) UpdateSubscriptionFilter(_ context.Context, id, excludePattern string) (SubscriptionItem, error) {
	trimmed := strings.TrimSpace(excludePattern)
	if err := subscription.ValidateExcludePattern(trimmed); err != nil {
		return SubscriptionItem{}, fmt.Errorf("validate exclude pattern: %w", err)
	}
	st, err := s.store.State()
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("read profile state: %w", err)
	}
	updated, err := s.store.SetSubscriptionExclude(id, trimmed)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("update subscription filter: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// RefreshSubscription 按来源类型重新读取本地文件或拉取远程订阅并更新 Draft 草稿，绝不中断当前运行中的 Core。
func (s *KiteService) RefreshSubscription(ctx context.Context, id string, useProxy bool) (SubscriptionItem, error) {
	sub, st, err := s.findSubscription(id)
	if err != nil {
		return SubscriptionItem{}, err
	}

	parsedFormat, err := parseSubscriptionFormat(sub.Format)
	if err != nil {
		return SubscriptionItem{}, err
	}

	var (
		rawPayload []byte
		userInfo   *profile.SubscriptionUserInfo
	)
	if sub.SourceKind == profile.SourceKindFile {
		payload, readErr := subscription.ReadLocalFile(sub.URL)
		if readErr != nil {
			_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, readErr.Error())
			return SubscriptionItem{}, fmt.Errorf("read local subscription: %w", readErr)
		}
		rawPayload = payload
	} else {
		if sub.UseProxy != useProxy {
			updatedSub, proxyErr := s.store.SetSubscriptionProxy(sub.ID, useProxy)
			if proxyErr != nil {
				return SubscriptionItem{}, fmt.Errorf("persist subscription proxy mode: %w", proxyErr)
			}
			sub = updatedSub
		}

		fetchOpts := subscription.FetchOptions{
			URL:       sub.URL,
			ProxyURL:  s.proxyURLForMode(st, useProxy),
			UserAgent: subscription.UserAgentForFormat(parsedFormat),
		}
		resp, fetchErr := s.fetcher.FetchWithOptions(ctx, fetchOpts)
		if fetchErr != nil {
			_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, fetchErr.Error())
			return SubscriptionItem{}, fmt.Errorf("fetch subscription: %w", fetchErr)
		}
		rawPayload = resp.Body
		if resp.UserInfo != nil {
			userInfo = &profile.SubscriptionUserInfo{
				UploadBytes:   resp.UserInfo.Upload,
				DownloadBytes: resp.UserInfo.Download,
				TotalBytes:    resp.UserInfo.Total,
				ExpireUnix:    resp.UserInfo.Expire,
			}
		}
	}

	parseOpts := subscription.ParseOptions{ExcludePattern: sub.ExcludePattern}
	parsed, err := subscription.ParseWithOptions(sub.Name, parsedFormat, rawPayload, parseOpts)
	if err != nil {
		_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, err.Error())
		return SubscriptionItem{}, fmt.Errorf("parse subscription: %w", err)
	}

	// 刷新 Draft 保持完整 canonical 配置，避免在 TUN 关闭状态下丢失原始 tun-in 定义。
	autoEnableKiteRules := parsed.Format == subscription.FormatSingBox &&
		profile.IsMinimalSingBoxConfig(parsed.NativeConfig) &&
		sub.UseKiteRules == nil
	useKiteRules := sub.UsesKiteRules() || autoEnableKiteRules
	configJSON, err := s.synthesizeParsed(parsed, true, useKiteRules)
	if err != nil {
		_, _ = s.store.UpdateSubscriptionMeta(sub.ID, sub.NodeCount, sub.UpdatedAt, err.Error())
		return SubscriptionItem{}, err
	}

	if err := s.store.SaveDraft(sub.ID, configJSON); err != nil {
		return SubscriptionItem{}, fmt.Errorf("save refreshed draft: %w", err)
	}
	if autoEnableKiteRules {
		if _, err := s.store.SetSubscriptionKiteRules(sub.ID, true); err != nil {
			return SubscriptionItem{}, fmt.Errorf("auto-enable kite rules: %w", err)
		}
	}

	now := time.Now().UTC()
	nodeCount := countParsedNodes(parsed)
	updated, err := s.store.UpdateSubscriptionRefresh(sub.ID, nodeCount, now, "", userInfo)
	if err != nil {
		return SubscriptionItem{}, fmt.Errorf("update subscription metadata: %w", err)
	}

	s.notifyStateChanged()
	return s.toSubscriptionItem(updated, st.ActiveProfileID), nil
}

// ApplySubscription 先经 Helper 校验 Draft 配置，再原子切换为 Applied 并重载或拉起 Core；无待生效 Draft 时允许切换回已有 Applied 配置。
func (s *KiteService) ApplySubscription(ctx context.Context, id string) (CoreStatus, error) {
	st, err := s.store.State()
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read profile state: %w", err)
	}

	if s.store.HasDraft(id) {
		if err := s.store.ApplyDraft(ctx, id, s.validateWithHelper); err != nil {
			return CoreStatus{}, fmt.Errorf("apply subscription: %w", err)
		}
	} else {
		canonicalBytes, readErr := s.store.ReadApplied(id)
		if readErr != nil {
			return CoreStatus{}, fmt.Errorf("apply subscription: %w", readErr)
		}
		if err := s.validateWithHelper(ctx, canonicalBytes); err != nil {
			return CoreStatus{}, fmt.Errorf("apply subscription: %w", err)
		}
		st.ActiveProfileID = id
		if err := s.store.SaveState(st); err != nil {
			return CoreStatus{}, fmt.Errorf("save active profile: %w", err)
		}
	}

	canonicalBytes, err := s.store.ReadApplied(id)
	if err != nil {
		return CoreStatus{}, fmt.Errorf("read applied profile: %w", err)
	}

	st.ActiveProfileID = id
	runtimeConfig, err := s.deriveRuntimeConfig(canonicalBytes, st)
	if err != nil {
		return CoreStatus{}, err
	}

	if err := s.reloadOrStartCore(ctx, id, runtimeConfig, st.Mode); err != nil {
		return CoreStatus{}, err
	}
	if st.SystemProxyEnabled {
		if err := s.syncSystemProxy(ctx, true, st.MixedPort); err != nil {
			return CoreStatus{}, err
		}
	}

	s.notifyStateChanged()
	return s.currentCoreStatus(ctx)
}

func (s *KiteService) loadSubscriptionsWithState() ([]SubscriptionItem, profile.State, error) {
	st, err := s.store.State()
	if err != nil {
		return nil, profile.State{}, fmt.Errorf("read profile state: %w", err)
	}
	subs, err := s.store.ListSubscriptions()
	if err != nil {
		return nil, profile.State{}, fmt.Errorf("list subscriptions: %w", err)
	}

	items := make([]SubscriptionItem, 0, len(subs))
	for _, sub := range subs {
		items = append(items, s.toSubscriptionItem(sub, st.ActiveProfileID))
	}
	return items, st, nil
}

func (s *KiteService) findSubscription(id string) (profile.Subscription, profile.State, error) {
	st, err := s.store.State()
	if err != nil {
		return profile.Subscription{}, profile.State{}, fmt.Errorf("read profile state: %w", err)
	}
	subs, err := s.store.ListSubscriptions()
	if err != nil {
		return profile.Subscription{}, profile.State{}, fmt.Errorf("list subscriptions: %w", err)
	}
	for _, sub := range subs {
		if sub.ID == id {
			return sub, st, nil
		}
	}
	return profile.Subscription{}, profile.State{}, fmt.Errorf("find subscription %s: %w", id, profile.ErrNotFound)
}

func (s *KiteService) toSubscriptionItem(sub profile.Subscription, activeID string) SubscriptionItem {
	updatedAt := ""
	if !sub.UpdatedAt.IsZero() {
		updatedAt = sub.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return SubscriptionItem{
		ID:             sub.ID,
		Name:           sub.Name,
		URL:            sub.URL,
		SourceKind:     sub.SourceKind,
		Format:         sub.Format,
		UseProxy:       sub.UseProxy,
		UseKiteRules:   sub.UsesKiteRules(),
		ExcludePattern: sub.ExcludePattern,
		NodeCount:      sub.NodeCount,
		UploadBytes:    sub.UploadBytes,
		DownloadBytes:  sub.DownloadBytes,
		TotalBytes:     sub.TotalBytes,
		ExpireUnix:     sub.ExpireUnix,
		UpdatedAt:      updatedAt,
		Applied:        sub.ID == activeID,
		HasDraft:       s.store.HasDraft(sub.ID),
		LastError:      sub.LastError,
	}
}

func (s *KiteService) proxyURLForMode(st profile.State, useProxy bool) string {
	if !useProxy {
		return ""
	}
	port := st.MixedPort
	if port <= 0 {
		port = profile.DefaultMixedPort
	}
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

func validateRemoteSubscriptionURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse subscription url %q: %w", raw, subscription.ErrInvalidURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("validate subscription url %q: %w", raw, subscription.ErrInvalidURL)
	}
	return nil
}

func parseSubscriptionFormat(raw string) (subscription.Format, error) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "singbox" {
		return subscription.FormatSingBox, nil
	}
	return subscription.ParseFormat(raw)
}

func countParsedNodes(parsed *subscription.ParseResult) int {
	if len(parsed.Nodes) > 0 {
		return len(parsed.Nodes)
	}
	if len(parsed.NativeConfig) == 0 {
		return 0
	}
	var doc struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(parsed.NativeConfig, &doc); err != nil {
		return 0
	}
	return len(doc.Outbounds)
}
