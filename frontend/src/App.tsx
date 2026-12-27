import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertCircle, AlertTriangle, X } from "lucide-react";
import {
  addSubscription,
  applySubscription,
  checkUpdate,
  deleteSubscription,
  getPolicyGroups,
  getRuleConfig,
  getSettings,
  getState,
  installHelper,
  installUpdate,
  listSubscriptions,
  openLogDir,
  recentLogs,
  refreshSubscription,
  selectOutbound,
  setMode,
  setSubscriptionKiteRules,
  setSubscriptionProxy,
  setSystemProxyEnabled,
  startCore,
  stopCore,
  testGroupLatency,
  testOutboundLatency,
  toggleTUN,
  uninstallHelper,
  updateRuleConfig,
  updateSettings,
  updateSubscription,
  type AddSubscriptionInput,
  type AppState,
  type CoreStatus,
  type CustomRule,
  type LogSource,
  type OutboundMode,
  type RuleAction,
  type RuleConfig,
  type Settings,
  type UpdateInfo,
  type UpdateSettingsRequest,
  type UpdateSubscriptionInput,
} from "./api/kite";
import { AppShell, type NavTab } from "./components/AppShell";
import { normalizeLocalePref, useI18n, type MessageKey } from "./i18n";
import { ActivityPage } from "./pages/ActivityPage";
import { CapturePage } from "./pages/CapturePage";
import { DecryptPage } from "./pages/DecryptPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { RewritePage } from "./pages/RewritePage";
import { RulesPage } from "./pages/RulesPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SourcesPage } from "./pages/SourcesPage";

const INITIAL_CORE: CoreStatus = {
  running: false,
  tunEnabled: false,
  systemProxyEnabled: false,
  mode: "rule",
  helperInstalled: false,
  helperRunning: false,
};

const INITIAL_SETTINGS: Settings = {
  theme: "system",
  language: "system",
  launchAtLogin: false,
  autoStartProxy: false,
  showTraySpeed: false,
  tunEnabled: false,
  systemProxyEnabled: false,
  allowLan: false,
  mixedPort: 1088,
  vpnCompat: true,
  vpnExcludeCidrs: [],
  vpnInternalDomains: [],
  vpnBypassProcesses: [],
  preferIpv6: false,
  mode: "rule",
  logLevel: "error",
  logDir: "",
  helperLogPath: "",
  version: "v0.0.3",
  autoCheckUpdate: true,
  updateIntervalHours: 6,
};

function toErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}

/** 将主题偏好同步到根节点 class，确保 Liquid Glass 变量与 Tailwind 暗色样式一致切换。 */
function applyDocumentTheme(theme: string, prefersDark: boolean) {
  const root = document.documentElement;
  const useDark = theme === "dark" || (theme !== "light" && prefersDark);
  root.classList.toggle("dark", useDark);
  root.classList.toggle("light", !useDark);
}

/** 从连接主机字符串提取规范化匹配目标，区分域名后缀与字面 IP。 */
function parseQuickRuleTarget(rawHost: string): {
  matchType: "domain_suffix" | "ip_cidr";
  value: string;
} {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[")) {
    const closeIdx = host.indexOf("]");
    if (closeIdx > 1) {
      host = host.slice(1, closeIdx);
    }
  } else {
    const firstColon = host.indexOf(":");
    const lastColon = host.lastIndexOf(":");
    if (firstColon > 0 && firstColon === lastColon) {
      host = host.slice(0, firstColon);
    }
  }
  const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  if (isIPv4) {
    return { matchType: "ip_cidr", value: `${host}/32` };
  }
  if (host.includes(":")) {
    return { matchType: "ip_cidr", value: `${host}/128` };
  }
  return { matchType: "domain_suffix", value: host };
}

/** Kite 主应用容器：统一编排运行态、设置持久化、主题同步与五页路由。 */
export function App() {
  const { setLocalePref, t } = useI18n();
  const [activeTab, setActiveTab] = useState<NavTab>("activity");
  const [state, setState] = useState<AppState>({
    version: "v0.0.3",
    helperVersion: "",
    helperNeedsUpdate: false,
    systemProxyEnabled: false,
    core: INITIAL_CORE,
    groups: [],
    subscriptions: [],
  });
  const [settings, setSettings] = useState<Settings>(INITIAL_SETTINGS);
  const [, setRuleConfig] = useState<RuleConfig | null>(null);
  const [latencies, setLatencies] = useState<Record<string, number>>({});
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [guideMsgKey, setGuideMsgKey] = useState<MessageKey | null>(null);
  const [highlightHelper, setHighlightHelper] = useState(0);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [testingGroups, setTestingGroups] = useState<Record<string, boolean>>(
    {},
  );
  const [testingOutbounds, setTestingOutbounds] = useState<
    Record<string, boolean>
  >({});
  const [testingAll, setTestingAll] = useState(false);
  const [selectingKey, setSelectingKey] = useState<string | null>(null);
  const [addingSub, setAddingSub] = useState(false);
  const [busySubAction, setBusySubAction] = useState<
    Record<
      string,
      "refresh" | "apply" | "delete" | "proxy" | "kiteRules" | undefined
    >
  >({});
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    applyDocumentTheme(settings.theme, media.matches);
    const onChange = (e: MediaQueryListEvent) => {
      applyDocumentTheme(settings.theme, e.matches);
    };
    media.addEventListener("change", onChange);
    return () => {
      media.removeEventListener("change", onChange);
    };
  }, [settings.theme]);

  /** 变更操作完成后统一回拉运行态与订阅列表，确保顶部状态胶囊、激活配置档与按钮态完全同步。 */
  const refreshState = useCallback(async () => {
    const [nextState, subscriptions] = await Promise.all([
      getState(),
      listSubscriptions(),
    ]);
    setState({ ...nextState, subscriptions });
    if (nextState.latestUpdate) {
      setUpdateInfo(nextState.latestUpdate);
    }
    if (nextState.core.helperRunning) {
      setGuideMsgKey(null);
    }
    setSettings((prev) => ({
      ...prev,
      tunEnabled: nextState.core.tunEnabled,
      systemProxyEnabled: nextState.core.systemProxyEnabled,
      mode: nextState.core.mode,
    }));
    setLatencies((prev) => {
      const merged = { ...prev };
      for (const g of nextState.groups) {
        if (g.latencies) {
          Object.assign(merged, g.latencies);
        }
      }
      return merged;
    });
  }, []);

  const syncAll = useCallback(async () => {
    try {
      const [nextState, nextSettings, subscriptions] = await Promise.all([
        getState(),
        getSettings(),
        listSubscriptions(),
      ]);
      setState({ ...nextState, subscriptions });
      if (nextState.latestUpdate) {
        setUpdateInfo(nextState.latestUpdate);
      }
      setSettings(nextSettings);
      setLocalePref(normalizeLocalePref(nextSettings.language));
      setLatencies((prev) => {
        const merged = { ...prev };
        for (const g of nextState.groups) {
          if (g.latencies) {
            Object.assign(merged, g.latencies);
          }
        }
        return merged;
      });
      setErrorMsg(null);
      if (nextState.core.helperRunning) {
        setGuideMsgKey(null);
      }
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    }
  }, [setLocalePref]);

  useEffect(() => {
    void syncAll();
  }, [syncAll]);

  const activeSub = useMemo(
    () =>
      state.subscriptions.find(
        (s) => s.applied || s.id === state.core.activeProfileId,
      ),
    [state.subscriptions, state.core.activeProfileId],
  );

  const totalNodes = useMemo(() => {
    const names = new Set<string>();
    for (const g of state.groups) {
      for (const n of g.all) {
        names.add(n);
      }
    }
    return names.size;
  }, [state.groups]);

  async function runCoreAction(key: string, fn: () => Promise<CoreStatus>) {
    setBusyAction(key);
    setErrorMsg(null);
    try {
      await fn();
      await refreshState();
      const groups = await getPolicyGroups().catch(() => null);
      if (groups) {
        setState((prev) => ({ ...prev, groups }));
      }
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleUpdateSettings(req: UpdateSettingsRequest) {
    setBusyAction("settings");
    setErrorMsg(null);
    try {
      const updated = await updateSettings(req);
      setSettings(updated);
      if (req.language !== undefined) {
        setLocalePref(normalizeLocalePref(updated.language));
      }
      if (
        req.mixedPort !== undefined ||
        req.mode !== undefined ||
        req.allowLan !== undefined
      ) {
        const nextState = await getState();
        setState(nextState);
      }
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusyAction(null);
    }
  }

  /** 后台服务未运行时跳转设置页并高亮 Helper 安装区，避免点击 TUN 或启动按钮无反馈。 */
  function guideToHelperInstall() {
    setErrorMsg(null);
    setGuideMsgKey("banner.helperGuideTun");
    setActiveTab("settings");
    setHighlightHelper((n) => n + 1);
  }

  /** 切换 TUN 模式前先校验后台服务状态，未就绪时自动引导安装。 */
  function handleToggleTUN(enabled: boolean) {
    if (!state.core.helperRunning) {
      guideToHelperInstall();
      return;
    }
    void runCoreAction("tun", () => toggleTUN(enabled));
  }

  /** 启动代理内核前先校验后台服务状态，未就绪时自动引导安装。 */
  function handleStartCore() {
    if (!state.core.helperRunning) {
      guideToHelperInstall();
      return;
    }
    void runCoreAction("start", startCore);
  }

  async function handleInstallHelper() {
    setBusyAction("helper");
    setErrorMsg(null);
    setGuideMsgKey(null);
    try {
      await installHelper();
      await syncAll();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleUninstallHelper() {
    setBusyAction("helper");
    setErrorMsg(null);
    try {
      await uninstallHelper();
      await syncAll();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleOpenLogDir() {
    setErrorMsg(null);
    try {
      await openLogDir();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    }
  }

  async function handleFetchLogs(source: LogSource): Promise<string[]> {
    setErrorMsg(null);
    try {
      return await recentLogs(source, 120);
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
      return [];
    }
  }

  async function handleSelectOutbound(groupTag: string, outbound: string) {
    const key = `${groupTag}::${outbound}`;
    setSelectingKey(key);
    setErrorMsg(null);
    try {
      await selectOutbound(groupTag, outbound);
      setState((prev) => ({
        ...prev,
        groups: prev.groups.map((g) =>
          g.tag === groupTag ? { ...g, now: outbound } : g,
        ),
      }));
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setSelectingKey(null);
    }
  }

  async function handleTestGroup(groupTag: string) {
    setTestingGroups((prev) => ({ ...prev, [groupTag]: true }));
    setErrorMsg(null);
    try {
      const results = await testGroupLatency(groupTag);
      setLatencies((prev) => ({ ...prev, ...results }));
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setTestingGroups((prev) => ({ ...prev, [groupTag]: false }));
    }
  }

  async function handleTestOutbound(outbound: string) {
    setTestingOutbounds((prev) => ({ ...prev, [outbound]: true }));
    setErrorMsg(null);
    try {
      const ms = await testOutboundLatency(outbound);
      setLatencies((prev) => ({ ...prev, [outbound]: ms }));
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setTestingOutbounds((prev) => ({ ...prev, [outbound]: false }));
    }
  }

  async function handleTestAll() {
    setTestingAll(true);
    setErrorMsg(null);
    try {
      const settled = await Promise.all(
        state.groups.map((g) => testGroupLatency(g.tag)),
      );
      setLatencies((prev) => {
        const merged = { ...prev };
        for (const map of settled) {
          Object.assign(merged, map);
        }
        return merged;
      });
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setTestingAll(false);
    }
  }

  /** 从活动连接明细一键写入最高优先级自定义规则，若已存在同目标规则则直接覆写动作；仅局部更新规则状态，避免触发全局刷新。 */
  const handleQuickAddRule = useCallback(
    async (rawHost: string, action: RuleAction) => {
      const target = parseQuickRuleTarget(rawHost);
      if (!target.value) {
        return;
      }
      setErrorMsg((prev) => (prev ? null : prev));
      try {
        const cfg = await getRuleConfig();
        const existing = cfg.customRules ?? [];
        const foundIdx = existing.findIndex(
          (r) =>
            r.matchType === target.matchType &&
            r.value.trim().toLowerCase() === target.value,
        );
        let nextRules: CustomRule[];
        if (foundIdx >= 0) {
          nextRules = existing.map((r, i) =>
            i === foundIdx ? { ...r, enabled: true, action } : r,
          );
        } else {
          const id = `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
          nextRules = [
            {
              id,
              enabled: true,
              matchType: target.matchType,
              value: target.value,
              action,
            },
            ...existing,
          ];
        }
        const updated = await updateRuleConfig({
          presets: cfg.presets,
          customRules: nextRules,
        });
        setRuleConfig(updated);
      } catch (err) {
        setErrorMsg(toErrorMessage(err));
        throw err;
      }
    },
    [],
  );

  async function handleAddSubscription(input: AddSubscriptionInput) {
    setAddingSub(true);
    setErrorMsg(null);
    try {
      await addSubscription(input);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
      throw err;
    } finally {
      setAddingSub(false);
    }
  }

  async function handleUpdateSubscription(
    id: string,
    input: UpdateSubscriptionInput,
  ) {
    setAddingSub(true);
    setErrorMsg(null);
    try {
      await updateSubscription(id, input);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
      throw err;
    } finally {
      setAddingSub(false);
    }
  }

  async function handleRefreshSubscription(id: string, useProxy: boolean) {
    setBusySubAction((prev) => ({ ...prev, [id]: "refresh" }));
    setErrorMsg(null);
    try {
      await refreshSubscription(id, useProxy);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusySubAction((prev) => ({ ...prev, [id]: undefined }));
    }
  }

  async function handleToggleSubscriptionProxy(id: string, useProxy: boolean) {
    setBusySubAction((prev) => ({ ...prev, [id]: "proxy" }));
    setErrorMsg(null);
    try {
      await setSubscriptionProxy(id, useProxy);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusySubAction((prev) => ({ ...prev, [id]: undefined }));
    }
  }

  async function handleToggleSubscriptionKiteRules(
    id: string,
    enabled: boolean,
  ) {
    setBusySubAction((prev) => ({ ...prev, [id]: "kiteRules" }));
    setErrorMsg(null);
    try {
      await setSubscriptionKiteRules(id, enabled);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusySubAction((prev) => ({ ...prev, [id]: undefined }));
    }
  }

  async function handleCheckUpdate(useProxy: boolean) {
    setCheckingUpdate(true);
    setErrorMsg(null);
    setUpdateError(null);
    try {
      const info = await checkUpdate(useProxy);
      setUpdateInfo(info);
    } catch (err) {
      const msg = toErrorMessage(err);
      setUpdateError(msg);
      setErrorMsg(msg);
    } finally {
      setCheckingUpdate(false);
    }
  }

  /** 触发应用内下载校验并安装最新版本，失败时在顶部错误横幅与更新行内同时提示。 */
  async function handleInstallUpdate() {
    setBusyAction("install-update");
    setErrorMsg(null);
    setUpdateError(null);
    try {
      await installUpdate(state.core.running);
    } catch (err) {
      const msg = toErrorMessage(err);
      setUpdateError(msg);
      setErrorMsg(msg);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleApplySubscription(id: string) {
    setBusySubAction((prev) => ({ ...prev, [id]: "apply" }));
    setErrorMsg(null);
    try {
      await applySubscription(id);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusySubAction((prev) => ({ ...prev, [id]: undefined }));
    }
  }

  async function handleDeleteSubscription(id: string) {
    setBusySubAction((prev) => ({ ...prev, [id]: "delete" }));
    setErrorMsg(null);
    try {
      await deleteSubscription(id);
      await refreshState();
    } catch (err) {
      setErrorMsg(toErrorMessage(err));
    } finally {
      setBusySubAction((prev) => ({ ...prev, [id]: undefined }));
    }
  }

  const version = state.version || settings.version || "v0.0.3";

  return (
    <AppShell
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      core={state.core}
      version={version}
      helperVersion={state.helperVersion}
      helperNeedsUpdate={state.helperNeedsUpdate}
      busyAction={busyAction}
      onToggleSystemProxy={(enabled) =>
        void runCoreAction("systemProxy", () => setSystemProxyEnabled(enabled))
      }
      onToggleTUN={handleToggleTUN}
      onInstallHelper={() => void handleInstallHelper()}
    >
      {guideMsgKey && (
        <div className="glass-card mb-4 flex items-start justify-between gap-3 rounded-2xl border-amber-500/35 px-3.5 py-2.5 text-[12px] text-amber-700 dark:text-amber-300">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{t(guideMsgKey)}</span>
          </div>
          <button
            type="button"
            onClick={() => setGuideMsgKey(null)}
            aria-label={t("common.dismiss")}
            title={t("common.dismiss")}
            className="shrink-0 rounded-full p-0.5 text-amber-500 hover:bg-amber-500/10"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="glass-card mb-4 flex items-start justify-between gap-3 rounded-2xl border-rose-500/35 px-3.5 py-2.5 text-[12px] text-rose-700 dark:text-rose-300">
          <div className="flex items-start gap-2">
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span className="break-all">{errorMsg}</span>
          </div>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            aria-label={t("common.dismiss")}
            title={t("common.dismiss")}
            className="shrink-0 rounded-full p-0.5 text-rose-500 hover:bg-rose-500/10"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {activeTab === "activity" && (
        <ActivityPage
          core={state.core}
          mixedPort={settings.mixedPort || 1088}
          allowLan={settings.allowLan}
          activeSub={activeSub}
          groups={state.groups}
          latencies={latencies}
          busyAction={busyAction}
          testingGroups={testingGroups}
          testingOutbounds={testingOutbounds}
          onSetMode={(mode: OutboundMode) =>
            void runCoreAction("mode", () => setMode(mode))
          }
          onTestGroup={(groupTag) => void handleTestGroup(groupTag)}
          onTestOutbound={(outbound) => void handleTestOutbound(outbound)}
          onQuickAddRule={handleQuickAddRule}
        />
      )}

      {activeTab === "capture" && (
        <CapturePage
          core={state.core}
          onNavigate={setActiveTab}
          onError={setErrorMsg}
        />
      )}

      {activeTab === "decrypt" && (
        <DecryptPage
          core={state.core}
          allowLan={settings.allowLan}
          mixedPort={settings.mixedPort || 1088}
          onEnableAllowLan={() =>
            handleUpdateSettings({ allowLan: true })
          }
          onNavigate={setActiveTab}
          onError={setErrorMsg}
        />
      )}

      {activeTab === "rewrite" && (
        <RewritePage core={state.core} onError={setErrorMsg} />
      )}

      {activeTab === "overview" && (
        <OverviewPage
          core={state.core}
          mixedPort={settings.mixedPort || 1088}
          allowLan={settings.allowLan}
          lanIps={settings.lanIps}
          activeSub={activeSub}
          totalNodes={totalNodes}
          busyAction={busyAction}
          onStartCore={handleStartCore}
          onStopCore={() => void runCoreAction("stop", stopCore)}
          onToggleTUN={handleToggleTUN}
          onToggleSystemProxy={(enabled) =>
            void runCoreAction("systemProxy", () =>
              setSystemProxyEnabled(enabled),
            )
          }
          onSetMode={(mode: OutboundMode) =>
            void runCoreAction("mode", () => setMode(mode))
          }
          onInstallHelper={() => void handleInstallHelper()}
          onNavigate={setActiveTab}
        />
      )}

      {activeTab === "policies" && (
        <PoliciesPage
          groups={state.groups}
          latencies={latencies}
          testingGroups={testingGroups}
          testingOutbounds={testingOutbounds}
          testingAll={testingAll}
          selectingKey={selectingKey}
          onSelectOutbound={(groupTag, outbound) =>
            void handleSelectOutbound(groupTag, outbound)
          }
          onTestGroup={(groupTag) => void handleTestGroup(groupTag)}
          onTestOutbound={(outbound) => void handleTestOutbound(outbound)}
          onTestAll={() => void handleTestAll()}
        />
      )}

      {activeTab === "rules" && (
        <RulesPage
          onError={setErrorMsg}
          onDNSChanged={() => {
            void getSettings()
              .then(setSettings)
              .catch(() => {});
          }}
        />
      )}

      {activeTab === "sources" && (
        <SourcesPage
          subscriptions={state.subscriptions}
          busySubAction={busySubAction}
          adding={addingSub}
          onAdd={handleAddSubscription}
          onUpdate={handleUpdateSubscription}
          onRefresh={(id, useProxy) =>
            void handleRefreshSubscription(id, useProxy)
          }
          onToggleProxy={(id, useProxy) =>
            void handleToggleSubscriptionProxy(id, useProxy)
          }
          onToggleKiteRules={(id, enabled) =>
            void handleToggleSubscriptionKiteRules(id, enabled)
          }
          onApply={(id) => void handleApplySubscription(id)}
          onDelete={(id) => void handleDeleteSubscription(id)}
        />
      )}

      {activeTab === "settings" && (
        <SettingsPage
          settings={settings}
          core={state.core}
          busyAction={busyAction}
          highlightHelper={highlightHelper}
          updateInfo={updateInfo}
          updateError={updateError}
          checkingUpdate={checkingUpdate}
          onUpdateSettings={handleUpdateSettings}
          onToggleTUN={handleToggleTUN}
          onToggleSystemProxy={(enabled) =>
            void runCoreAction("systemProxy", () =>
              setSystemProxyEnabled(enabled),
            )
          }
          onInstallHelper={() => void handleInstallHelper()}
          onUninstallHelper={() => void handleUninstallHelper()}
          onOpenLogDir={() => void handleOpenLogDir()}
          onFetchLogs={handleFetchLogs}
          onCheckUpdate={(useProxy) => void handleCheckUpdate(useProxy)}
          onInstallUpdate={() => void handleInstallUpdate()}
        />
      )}
    </AppShell>
  );
}
