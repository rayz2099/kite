import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Check,
  ChevronDown,
  Clock,
  Compass,
  FileText,
  FolderOpen,
  Globe,
  HardDrive,
  Home,
  Layers,
  Link2,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  Route,
  Server,
  ShieldBan,
  Sparkles,
  Trash2,
  ZapOff,
} from "lucide-react";
import {
  addCustomRuleSet,
  deleteCustomRuleSet,
  getDNSConfig,
  getRuleConfig,
  getRuleSetState,
  pickSubscriptionFile,
  resetDNSConfig,
  resetRuleConfig,
  syncRuleSets,
  updateDNSConfig,
  updateRuleConfig,
  updateRuleSetConfig,
  type CustomRule,
  type CustomRuleSet,
  type DnsConfig,
  type DNSStrategy,
  type HostEntry,
  type ItemStatus,
  type Presets,
  type RuleAction,
  type RuleConfig,
  type RuleMatchType,
  type RuleSetConfig,
  type RuleSetFormat,
  type RuleSetState,
} from "../api/kite";
import { GlassSwitch } from "../components/GlassSwitch";
import { RouteTestBar } from "../components/RouteTestBar";
import { useI18n, type Locale, type MessageKey } from "../i18n";

type RulesTab = "routing" | "rulesets" | "dns";

interface RulesPageProps {
  onError: (msg: string | null) => void;
}

const DEFAULT_PRESETS: Presets = {
  cnDirect: true,
  privateDirect: true,
  blockQuic: true,
  aiProxy: true,
  adBlock: false,
};

const DEFAULT_RULE_CONFIG: RuleConfig = {
  presets: DEFAULT_PRESETS,
  customRules: [],
};

const DEFAULT_DNS_CONFIG: DnsConfig = {
  directServer: "https://doh.pub/dns-query",
  remoteServer: "https://dns.google/dns-query",
  strategy: "prefer_ipv4",
  hosts: [],
};

const DEFAULT_RULESET_CONFIG: RuleSetConfig = {
  autoSync: true,
  syncIntervalHours: 24,
  useProxy: false,
  upstreamBaseUrl: "",
  custom: [],
};

const MATCH_TYPE_OPTIONS: Array<{
  value: RuleMatchType;
  labelKey: MessageKey;
}> = [
  { value: "domain", labelKey: "rules.matchDomain" },
  { value: "domain_suffix", labelKey: "rules.matchSuffix" },
  { value: "domain_keyword", labelKey: "rules.matchKeyword" },
  { value: "ip_cidr", labelKey: "rules.matchCidr" },
  { value: "process_name", labelKey: "rules.matchProcess" },
];

const ACTION_OPTIONS: Array<{ value: RuleAction; labelKey: MessageKey }> = [
  { value: "proxy", labelKey: "rules.actionProxy" },
  { value: "direct", labelKey: "rules.actionDirect" },
  { value: "reject", labelKey: "rules.actionReject" },
];

const INTERVAL_OPTIONS: Array<{ value: number; labelKey: MessageKey }> = [
  { value: 6, labelKey: "rules.rsInterval6h" },
  { value: 12, labelKey: "rules.rsInterval12h" },
  { value: 24, labelKey: "rules.rsInterval24h" },
  { value: 168, labelKey: "rules.rsInterval7d" },
];

const STRATEGY_OPTIONS: Array<{ value: DNSStrategy; labelKey: MessageKey }> = [
  { value: "prefer_ipv4", labelKey: "rules.dnsPreferIpv4" },
  { value: "ipv4_only", labelKey: "rules.dnsIpv4Only" },
  { value: "prefer_ipv6", labelKey: "rules.dnsPreferIpv6" },
];

const FORMAT_OPTIONS: Array<{ value: RuleSetFormat; labelKey: MessageKey }> = [
  { value: "binary", labelKey: "rules.rsFormatBinary" },
  { value: "source", labelKey: "rules.rsFormatSource" },
];

const PRESET_ITEMS: Array<{
  key: keyof Presets;
  labelKey: MessageKey;
  icon: typeof Compass;
}> = [
  { key: "cnDirect", labelKey: "rules.presetCnDirect", icon: Compass },
  { key: "privateDirect", labelKey: "rules.presetPrivateDirect", icon: Home },
  { key: "blockQuic", labelKey: "rules.presetBlockQuic", icon: ZapOff },
  { key: "aiProxy", labelKey: "rules.presetAiProxy", icon: Sparkles },
  { key: "adBlock", labelKey: "rules.presetAdBlock", icon: ShieldBan },
];

function toErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** 格式化规则集缓存文件大小，保持等宽紧凑展示。 */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "—";
  }
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const fixed = idx === 0 || val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(fixed)} ${units[idx]}`;
}

/** 按当前语言格式化规则集最近更新时间。 */
function formatTimestamp(
  raw: string,
  locale: Locale,
  emptyLabel: string,
): string {
  if (!raw) {
    return emptyLabel;
  }
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    return raw;
  }
  return parsed.toLocaleString(locale === "zh" ? "zh-CN" : "en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** 从本地文件路径提取默认标签名，减少手动输入成本。 */
function inferTagFromPath(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  const fileName = segments[segments.length - 1] ?? "";
  const dotIdx = fileName.lastIndexOf(".");
  const stem = dotIdx > 0 ? fileName.slice(0, dotIdx) : fileName;
  return stem.replace(/[^a-zA-Z0-9_-]/g, "-").toLowerCase();
}

/** 返回不同路由动作对应的低饱和胶囊语义配色。 */
function actionPillClass(action: string): string {
  switch (action) {
    case "direct":
      return "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300";
    case "reject":
      return "bg-rose-500/14 text-rose-700 dark:text-rose-300";
    default:
      return "bg-sky-500/14 text-sky-700 dark:text-sky-300";
  }
}

/** 规则页：Surge macOS Liquid Glass 风格三段式分流控制台（路由 / 规则集 / DNS）。 */
export function RulesPage({ onError }: RulesPageProps) {
  const { locale, t } = useI18n();
  const [subTab, setSubTab] = useState<RulesTab>("routing");
  const [loading, setLoading] = useState(true);

  // Tab 1: Routing state
  const [ruleConfig, setRuleConfig] = useState<RuleConfig>(DEFAULT_RULE_CONFIG);
  const [savingRule, setSavingRule] = useState(false);
  const [newMatchType, setNewMatchType] =
    useState<RuleMatchType>("domain_suffix");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<RuleAction>("proxy");

  // Tab 2: RuleSets state
  const [rsState, setRsState] = useState<RuleSetState>({
    config: DEFAULT_RULESET_CONFIG,
    items: [],
  });
  const [upstreamDraft, setUpstreamDraft] = useState("");
  const [savingRs, setSavingRs] = useState(false);
  const [syncingRs, setSyncingRs] = useState(false);
  const [syncBadge, setSyncBadge] = useState<string | null>(null);
  const [csTag, setCsTag] = useState("");
  const [csSource, setCsSource] = useState("");
  const [csFormat, setCsFormat] = useState<RuleSetFormat>("binary");
  const [csAction, setCsAction] = useState<RuleAction>("proxy");
  const [pickingCsFile, setPickingCsFile] = useState(false);

  // Tab 3: DNS state
  const [dnsDraft, setDnsDraft] = useState<DnsConfig>(DEFAULT_DNS_CONFIG);
  const [savingDns, setSavingDns] = useState(false);
  const [dnsSavedFlash, setDnsSavedFlash] = useState(false);
  const [newHostDomain, setNewHostDomain] = useState("");
  const [newHostIp, setNewHostIp] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [rules, rulesets, dns] = await Promise.all([
        getRuleConfig(),
        getRuleSetState(),
        getDNSConfig(),
      ]);
      setRuleConfig({
        presets: rules.presets ?? DEFAULT_PRESETS,
        customRules: rules.customRules ?? [],
      });
      setRsState({
        config: rulesets.config ?? DEFAULT_RULESET_CONFIG,
        items: rulesets.items ?? [],
      });
      setUpstreamDraft(rulesets.config?.upstreamBaseUrl ?? "");
      setDnsDraft({
        directServer: dns.directServer || DEFAULT_DNS_CONFIG.directServer,
        remoteServer: dns.remoteServer || DEFAULT_DNS_CONFIG.remoteServer,
        strategy: dns.strategy || DEFAULT_DNS_CONFIG.strategy,
        hosts: dns.hosts ?? [],
      });
      onError(null);
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [onError]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const builtinRuleSets = useMemo(
    () => rsState.items.filter((item) => item.builtin),
    [rsState.items],
  );
  const customRuleSets = useMemo(
    () => rsState.items.filter((item) => !item.builtin),
    [rsState.items],
  );

  const matchTypeLabel = useCallback(
    (mt: string): string => {
      const opt = MATCH_TYPE_OPTIONS.find((o) => o.value === mt);
      return opt ? t(opt.labelKey) : mt;
    },
    [t],
  );

  const actionLabel = useCallback(
    (act: string): string => {
      const opt = ACTION_OPTIONS.find((o) => o.value === act);
      return opt ? t(opt.labelKey) : act;
    },
    [t],
  );

  // ---- Tab 1 handlers ----

  async function commitRuleConfig(next: RuleConfig) {
    setSavingRule(true);
    onError(null);
    try {
      const updated = await updateRuleConfig(next);
      setRuleConfig({
        presets: updated.presets ?? DEFAULT_PRESETS,
        customRules: updated.customRules ?? [],
      });
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingRule(false);
    }
  }

  function handleTogglePreset(key: keyof Presets, enabled: boolean) {
    const next: RuleConfig = {
      ...ruleConfig,
      presets: { ...ruleConfig.presets, [key]: enabled },
    };
    void commitRuleConfig(next);
  }

  async function handleResetRules() {
    setSavingRule(true);
    onError(null);
    try {
      const reset = await resetRuleConfig();
      setRuleConfig({
        presets: reset.presets ?? DEFAULT_PRESETS,
        customRules: reset.customRules ?? [],
      });
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingRule(false);
    }
  }

  function handleAddCustomRule(e: FormEvent) {
    e.preventDefault();
    const val = newRuleValue.trim();
    if (!val) {
      return;
    }
    const id = `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const nextRule: CustomRule = {
      id,
      enabled: true,
      matchType: newMatchType,
      value: val,
      action: newRuleAction,
    };
    const next: RuleConfig = {
      ...ruleConfig,
      customRules: [nextRule, ...ruleConfig.customRules],
    };
    setNewRuleValue("");
    void commitRuleConfig(next);
  }

  function handleToggleCustomRule(id: string, enabled: boolean) {
    const next: RuleConfig = {
      ...ruleConfig,
      customRules: ruleConfig.customRules.map((r) =>
        r.id === id ? { ...r, enabled } : r,
      ),
    };
    void commitRuleConfig(next);
  }

  function handleDeleteCustomRule(id: string) {
    const next: RuleConfig = {
      ...ruleConfig,
      customRules: ruleConfig.customRules.filter((r) => r.id !== id),
    };
    void commitRuleConfig(next);
  }

  // ---- Tab 2 handlers ----

  async function commitRuleSetConfig(nextCfg: RuleSetConfig) {
    setSavingRs(true);
    onError(null);
    try {
      const updated = await updateRuleSetConfig(nextCfg);
      setRsState({
        config: updated.config ?? DEFAULT_RULESET_CONFIG,
        items: updated.items ?? [],
      });
      setUpstreamDraft(updated.config?.upstreamBaseUrl ?? "");
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingRs(false);
    }
  }

  const upstreamDirty =
    upstreamDraft.trim() !== (rsState.config.upstreamBaseUrl ?? "").trim();

  function handleCommitUpstream() {
    if (!upstreamDirty) {
      return;
    }
    void commitRuleSetConfig({
      ...rsState.config,
      upstreamBaseUrl: upstreamDraft.trim(),
    });
  }

  async function handleSyncNow() {
    setSyncingRs(true);
    setSyncBadge(null);
    onError(null);
    try {
      const summary = await syncRuleSets();
      setRsState({
        config: summary.state.config ?? DEFAULT_RULESET_CONFIG,
        items: summary.state.items ?? [],
      });
      const total = summary.result.succeeded + summary.result.failed;
      setSyncBadge(
        t("rules.rsSyncDone", { ok: summary.result.succeeded, total }),
      );
      window.setTimeout(() => {
        setSyncBadge(null);
      }, 4000);
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSyncingRs(false);
    }
  }

  async function handlePickCustomRuleSetFile() {
    setPickingCsFile(true);
    onError(null);
    try {
      const selected = await pickSubscriptionFile();
      if (!selected) {
        return;
      }
      setCsSource(selected);
      if (selected.toLowerCase().endsWith(".json")) {
        setCsFormat("source");
      } else if (selected.toLowerCase().endsWith(".srs")) {
        setCsFormat("binary");
      }
      if (!csTag.trim()) {
        const inferred = inferTagFromPath(selected);
        if (inferred) {
          setCsTag(inferred);
        }
      }
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setPickingCsFile(false);
    }
  }

  async function handleAddCustomRuleSet(e: FormEvent) {
    e.preventDefault();
    const tag = csTag.trim();
    const source = csSource.trim();
    if (!tag || !source) {
      return;
    }
    const isRemote = /^https?:\/\//i.test(source);
    const payload: CustomRuleSet = {
      tag,
      name: tag,
      sourceKind: isRemote ? "url" : "file",
      source,
      format: csFormat,
      action: csAction,
      enabled: true,
    };
    setSavingRs(true);
    onError(null);
    try {
      const updated = await addCustomRuleSet(payload);
      setRsState({
        config: updated.config ?? DEFAULT_RULESET_CONFIG,
        items: updated.items ?? [],
      });
      setCsTag("");
      setCsSource("");
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingRs(false);
    }
  }

  async function handleDeleteCustomRuleSet(tag: string) {
    setSavingRs(true);
    onError(null);
    try {
      const updated = await deleteCustomRuleSet(tag);
      setRsState({
        config: updated.config ?? DEFAULT_RULESET_CONFIG,
        items: updated.items ?? [],
      });
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingRs(false);
    }
  }

  // ---- Tab 3 handlers ----

  function handleAddHost(e: FormEvent) {
    e.preventDefault();
    const domain = newHostDomain.trim();
    const ip = newHostIp.trim();
    if (!domain || !ip) {
      return;
    }
    const entry: HostEntry = { domain, ip };
    setDnsDraft((prev) => ({
      ...prev,
      hosts: [
        ...prev.hosts.filter(
          (h) => h.domain.toLowerCase() !== domain.toLowerCase(),
        ),
        entry,
      ],
    }));
    setNewHostDomain("");
    setNewHostIp("");
  }

  function handleRemoveHost(domain: string) {
    setDnsDraft((prev) => ({
      ...prev,
      hosts: prev.hosts.filter((h) => h.domain !== domain),
    }));
  }

  async function handleSaveDNS() {
    setSavingDns(true);
    onError(null);
    try {
      const updated = await updateDNSConfig({
        directServer: dnsDraft.directServer.trim(),
        remoteServer: dnsDraft.remoteServer.trim(),
        strategy: dnsDraft.strategy,
        hosts: dnsDraft.hosts,
      });
      setDnsDraft({
        directServer: updated.directServer,
        remoteServer: updated.remoteServer,
        strategy: updated.strategy,
        hosts: updated.hosts ?? [],
      });
      setDnsSavedFlash(true);
      window.setTimeout(() => {
        setDnsSavedFlash(false);
      }, 2000);
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingDns(false);
    }
  }

  async function handleResetDNS() {
    setSavingDns(true);
    onError(null);
    try {
      const reset = await resetDNSConfig();
      setDnsDraft({
        directServer: reset.directServer,
        remoteServer: reset.remoteServer,
        strategy: reset.strategy,
        hosts: reset.hosts ?? [],
      });
    } catch (err) {
      onError(toErrorMessage(err));
    } finally {
      setSavingDns(false);
    }
  }

  function renderRuleSetStatusRow(item: ItemStatus, removable: boolean) {
    const isLocalFile = item.sourceKind === "file";
    return (
      <div
        key={item.tag}
        className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-2.5"
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="font-mono-num truncate text-[12px] font-semibold text-[var(--text-primary)]">
            {item.tag}
          </span>
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
              item.cached || isLocalFile
                ? "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300"
                : "bg-amber-500/14 text-amber-700 dark:text-amber-300"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                item.cached || isLocalFile ? "bg-emerald-500" : "bg-amber-500"
              }`}
            />
            <span>
              {isLocalFile
                ? t("rules.rsLocal")
                : item.cached
                  ? t("rules.rsCached")
                  : t("rules.rsRemote")}
            </span>
          </span>
          <span className="glass-well font-mono-num rounded-full px-2 py-0.5 text-[10px] font-medium text-[var(--text-muted)]">
            {item.format === "source" ? "json" : "srs"}
          </span>
          {!item.builtin && item.action && (
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${actionPillClass(item.action)}`}
            >
              {actionLabel(item.action)}
            </span>
          )}
        </div>

        <div className="flex items-center gap-3 text-[11px] text-[var(--text-muted)]">
          <span className="font-mono-num inline-flex items-center gap-1">
            <HardDrive className="h-3 w-3" />
            <span>{formatBytes(item.sizeBytes)}</span>
          </span>
          <span className="font-mono-num inline-flex items-center gap-1">
            <Clock className="h-3 w-3" />
            <span>
              {formatTimestamp(item.updatedAt, locale, t("common.never"))}
            </span>
          </span>
          {removable && (
            <button
              type="button"
              disabled={savingRs}
              onClick={() => void handleDeleteCustomRuleSet(item.tag)}
              title={t("rules.delete")}
              aria-label={t("rules.delete")}
              className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-rose-600 disabled:opacity-45 dark:hover:text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="page-title">{t("rules.title")}</h1>

        {/* Surge 风格三段式毛玻璃分段控制器 */}
        <div className="glass-well inline-flex rounded-xl p-0.5">
          {(
            [
              { id: "routing", labelKey: "rules.tabRouting", icon: Route },
              { id: "rulesets", labelKey: "rules.tabRuleSets", icon: Layers },
              { id: "dns", labelKey: "rules.tabDns", icon: Globe },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = subTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSubTab(tab.id)}
                className={`tactile inline-flex items-center gap-1.5 rounded-lg px-3 py-1 text-[11px] font-semibold ${
                  active
                    ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{t(tab.labelKey)}</span>
              </button>
            );
          })}
        </div>
      </header>

      {/* Surge 风格顶部实时路由诊断测试条 */}
      <RouteTestBar />

      {loading ? (
        <div className="glass-card flex items-center justify-center rounded-2xl py-12 text-[var(--text-muted)]">
          <Loader2 className="h-5 w-5 animate-spin" />
        </div>
      ) : (
        <>
          {/* Tab 1: 路由（内置预设 + 自定义规则） */}
          {subTab === "routing" && (
            <div className="space-y-5">
              <section className="space-y-2">
                <div className="flex items-center justify-between px-1">
                  <h2 className="meta-label">{t("rules.presetsTitle")}</h2>
                  <button
                    type="button"
                    disabled={savingRule}
                    onClick={() => void handleResetRules()}
                    title={t("rules.reset")}
                    aria-label={t("rules.reset")}
                    className="tactile glass-pill inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>{t("rules.reset")}</span>
                  </button>
                </div>

                <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
                  {PRESET_ITEMS.map((item) => {
                    const Icon = item.icon;
                    return (
                      <div
                        key={item.key}
                        className="flex items-center justify-between gap-4 px-4 py-2.5"
                      >
                        <div className="flex items-center gap-2.5 text-[13px] font-medium">
                          <Icon className="h-4 w-4 text-[var(--text-secondary)]" />
                          <span>{t(item.labelKey)}</span>
                        </div>
                        <GlassSwitch
                          checked={Boolean(ruleConfig.presets[item.key])}
                          disabled={savingRule}
                          label={t(item.labelKey)}
                          onChange={(next) => handleTogglePreset(item.key, next)}
                        />
                      </div>
                    );
                  })}
                </div>
              </section>

              <section className="space-y-2">
                <h2 className="meta-label px-1">{t("rules.customTitle")}</h2>
                <div className="glass-card overflow-hidden rounded-2xl">
                  <form
                    onSubmit={handleAddCustomRule}
                    className="flex flex-wrap items-center gap-2 border-b border-[var(--glass-divider)] p-3"
                  >
                    <div className="relative inline-flex items-center">
                      <select
                        value={newMatchType}
                        onChange={(e) =>
                          setNewMatchType(e.target.value as RuleMatchType)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {MATCH_TYPE_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <input
                      type="text"
                      value={newRuleValue}
                      onChange={(e) => setNewRuleValue(e.target.value)}
                      placeholder={t("rules.valuePlaceholder")}
                      className="glass-input font-mono-num min-w-[160px] flex-1 rounded-xl px-3 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
                    />

                    <div className="relative inline-flex items-center">
                      <select
                        value={newRuleAction}
                        onChange={(e) =>
                          setNewRuleAction(e.target.value as RuleAction)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {ACTION_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <button
                      type="submit"
                      disabled={savingRule || !newRuleValue.trim()}
                      className="tactile inline-flex items-center gap-1 rounded-full bg-zinc-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{t("rules.add")}</span>
                    </button>
                  </form>

                  {ruleConfig.customRules.length === 0 ? (
                    <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
                      {t("rules.emptyCustom")}
                    </div>
                  ) : (
                    <div className="divide-y divide-[var(--glass-divider)]">
                      {ruleConfig.customRules.map((rule) => (
                        <div
                          key={rule.id}
                          className="flex items-center justify-between gap-3 px-4 py-2.5"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="glass-well shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]">
                              {matchTypeLabel(rule.matchType)}
                            </span>
                            <code
                              className={`selectable font-mono-num truncate text-[12px] font-medium ${
                                rule.enabled
                                  ? "text-[var(--text-primary)]"
                                  : "text-[var(--text-muted)] line-through"
                              }`}
                            >
                              {rule.value}
                            </code>
                            <span
                              className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold ${actionPillClass(rule.action)}`}
                            >
                              {actionLabel(rule.action)}
                            </span>
                          </div>

                          <div className="flex shrink-0 items-center gap-2">
                            <GlassSwitch
                              checked={rule.enabled}
                              disabled={savingRule}
                              label={rule.value}
                              onChange={(next) =>
                                handleToggleCustomRule(rule.id, next)
                              }
                            />
                            <button
                              type="button"
                              disabled={savingRule}
                              onClick={() => handleDeleteCustomRule(rule.id)}
                              title={t("rules.delete")}
                              aria-label={t("rules.delete")}
                              className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-rose-600 disabled:opacity-45 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </section>
            </div>
          )}

          {/* Tab 2: 规则集（上游同步 + 内置状态 + 自定义规则集） */}
          {subTab === "rulesets" && (
            <div className="space-y-5">
              <section className="space-y-2">
                <div className="flex items-center justify-between px-1">
                  <h2 className="meta-label">{t("rules.rsSyncTitle")}</h2>
                  <div className="flex items-center gap-2">
                    {syncBadge && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/14 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                        <Check className="h-3 w-3" />
                        <span>{syncBadge}</span>
                      </span>
                    )}
                    <button
                      type="button"
                      disabled={syncingRs}
                      onClick={() => void handleSyncNow()}
                      className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3 py-1 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
                    >
                      {syncingRs ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <RefreshCw className="h-3 w-3" />
                      )}
                      <span>
                        {syncingRs
                          ? t("rules.rsSyncing")
                          : t("rules.rsSyncNow")}
                      </span>
                    </button>
                  </div>
                </div>

                <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
                  <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                    <div className="flex items-center gap-2.5 text-[13px] font-medium">
                      <RefreshCw className="h-4 w-4 text-[var(--text-secondary)]" />
                      <span>{t("rules.rsAutoSync")}</span>
                    </div>
                    <div className="flex items-center gap-2.5">
                      {rsState.config.autoSync && (
                        <div className="relative inline-flex items-center">
                          <select
                            value={rsState.config.syncIntervalHours || 24}
                            disabled={savingRs}
                            aria-label={t("rules.rsInterval")}
                            onChange={(e) =>
                              void commitRuleSetConfig({
                                ...rsState.config,
                                syncIntervalHours: Number.parseInt(
                                  e.target.value,
                                  10,
                                ),
                              })
                            }
                            className="glass-input font-mono-num cursor-pointer appearance-none rounded-xl py-1 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
                          >
                            {INTERVAL_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>
                                {t(opt.labelKey)}
                              </option>
                            ))}
                          </select>
                          <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                        </div>
                      )}
                      <GlassSwitch
                        checked={rsState.config.autoSync}
                        disabled={savingRs}
                        label={t("rules.rsAutoSync")}
                        onChange={(next) =>
                          void commitRuleSetConfig({
                            ...rsState.config,
                            autoSync: next,
                          })
                        }
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div className="flex items-center gap-2.5 text-[13px] font-medium">
                      <Globe className="h-4 w-4 text-[var(--text-secondary)]" />
                      <span>{t("rules.rsUseProxy")}</span>
                    </div>
                    <GlassSwitch
                      checked={rsState.config.useProxy}
                      disabled={savingRs}
                      label={t("rules.rsUseProxy")}
                      onChange={(next) =>
                        void commitRuleSetConfig({
                          ...rsState.config,
                          useProxy: next,
                        })
                      }
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                    <div className="flex items-center gap-2.5 text-[13px] font-medium">
                      <Link2 className="h-4 w-4 text-[var(--text-secondary)]" />
                      <span>{t("rules.rsUpstreamUrl")}</span>
                    </div>
                    <div className="flex min-w-[240px] flex-1 items-center justify-end gap-1.5 sm:max-w-md">
                      <input
                        type="url"
                        value={upstreamDraft}
                        onChange={(e) => setUpstreamDraft(e.target.value)}
                        onBlur={handleCommitUpstream}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.currentTarget.blur();
                          }
                        }}
                        placeholder={t("rules.rsUpstreamPlaceholder")}
                        className="glass-input font-mono-num w-full rounded-xl px-2.5 py-1 text-[11px] placeholder:text-[var(--text-muted)]"
                      />
                      {upstreamDirty && (
                        <button
                          type="button"
                          disabled={savingRs}
                          onClick={handleCommitUpstream}
                          title={t("common.save")}
                          aria-label={t("common.save")}
                          className="tactile flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-emerald-500 text-white hover:bg-emerald-600 disabled:opacity-45"
                        >
                          <Check className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              </section>

              <section className="space-y-2">
                <h2 className="meta-label px-1">{t("rules.rsBuiltinTitle")}</h2>
                <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
                  {builtinRuleSets.map((item) =>
                    renderRuleSetStatusRow(item, false),
                  )}
                </div>
              </section>

              <section className="space-y-2">
                <h2 className="meta-label px-1">{t("rules.rsCustomTitle")}</h2>
                <div className="glass-card overflow-hidden rounded-2xl">
                  <form
                    onSubmit={(e) => void handleAddCustomRuleSet(e)}
                    className="flex flex-wrap items-center gap-2 border-b border-[var(--glass-divider)] p-3"
                  >
                    <input
                      type="text"
                      value={csTag}
                      onChange={(e) => setCsTag(e.target.value)}
                      placeholder={t("rules.rsTagPlaceholder")}
                      className="glass-input font-mono-num w-28 rounded-xl px-2.5 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
                    />

                    <div className="flex min-w-[180px] flex-1 items-center gap-1.5">
                      <input
                        type="text"
                        value={csSource}
                        onChange={(e) => setCsSource(e.target.value)}
                        placeholder={t("rules.rsSourcePlaceholder")}
                        className="glass-input font-mono-num min-w-0 flex-1 rounded-xl px-2.5 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
                      />
                      <button
                        type="button"
                        disabled={pickingCsFile}
                        onClick={() => void handlePickCustomRuleSetFile()}
                        title={t("sources.browseFile")}
                        aria-label={t("sources.browseFile")}
                        className="tactile glass-pill flex h-8 w-8 shrink-0 items-center justify-center rounded-xl text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                      >
                        {pickingCsFile ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <FolderOpen className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>

                    <div className="relative inline-flex items-center">
                      <select
                        value={csFormat}
                        onChange={(e) =>
                          setCsFormat(e.target.value as RuleSetFormat)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {FORMAT_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <div className="relative inline-flex items-center">
                      <select
                        value={csAction}
                        onChange={(e) =>
                          setCsAction(e.target.value as RuleAction)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {ACTION_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <button
                      type="submit"
                      disabled={savingRs || !csTag.trim() || !csSource.trim()}
                      className="tactile inline-flex items-center gap-1 rounded-full bg-zinc-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{t("rules.add")}</span>
                    </button>
                  </form>

                  {customRuleSets.length === 0 ? (
                    <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
                      {t("rules.rsEmptyCustom")}
                    </div>
                  ) : (
                    <div className="divide-y divide-[var(--glass-divider)]">
                      {customRuleSets.map((item) =>
                        renderRuleSetStatusRow(item, true),
                      )}
                    </div>
                  )}
                </div>
              </section>
            </div>
          )}

          {/* Tab 3: 分流 DNS */}
          {subTab === "dns" && (
            <section className="space-y-3">
              <h2 className="meta-label px-1">{t("rules.dnsTitle")}</h2>
              <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
                <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="flex items-center gap-2.5 text-[13px] font-medium">
                    <Server className="h-4 w-4 text-[var(--text-secondary)]" />
                    <span>{t("rules.dnsDirect")}</span>
                  </div>
                  <input
                    type="text"
                    value={dnsDraft.directServer}
                    onChange={(e) =>
                      setDnsDraft((prev) => ({
                        ...prev,
                        directServer: e.target.value,
                      }))
                    }
                    className="glass-input font-mono-num w-full rounded-xl px-3 py-1.5 text-[12px] sm:w-80"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="flex items-center gap-2.5 text-[13px] font-medium">
                    <Globe className="h-4 w-4 text-[var(--text-secondary)]" />
                    <span>{t("rules.dnsRemote")}</span>
                  </div>
                  <input
                    type="text"
                    value={dnsDraft.remoteServer}
                    onChange={(e) =>
                      setDnsDraft((prev) => ({
                        ...prev,
                        remoteServer: e.target.value,
                      }))
                    }
                    className="glass-input font-mono-num w-full rounded-xl px-3 py-1.5 text-[12px] sm:w-80"
                  />
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <div className="flex items-center gap-2.5 text-[13px] font-medium">
                    <Network className="h-4 w-4 text-[var(--text-secondary)]" />
                    <span>{t("rules.dnsStrategy")}</span>
                  </div>
                  <div className="relative inline-flex items-center">
                    <select
                      value={dnsDraft.strategy || "prefer_ipv4"}
                      onChange={(e) =>
                        setDnsDraft((prev) => ({
                          ...prev,
                          strategy: e.target.value as DNSStrategy,
                        }))
                      }
                      className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-3 pr-7 text-[12px] font-semibold text-[var(--text-primary)]"
                    >
                      {STRATEGY_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {t(opt.labelKey)}
                        </option>
                      ))}
                    </select>
                    <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                  </div>
                </div>

                <div className="space-y-2.5 px-4 py-3">
                  <div className="flex items-center gap-2.5 text-[13px] font-medium">
                    <FileText className="h-4 w-4 text-[var(--text-secondary)]" />
                    <span>{t("rules.dnsHosts")}</span>
                  </div>

                  <form
                    onSubmit={handleAddHost}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <input
                      type="text"
                      value={newHostDomain}
                      onChange={(e) => setNewHostDomain(e.target.value)}
                      placeholder={t("rules.dnsHostDomainPlaceholder")}
                      className="glass-input font-mono-num min-w-[160px] flex-1 rounded-xl px-2.5 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
                    />
                    <input
                      type="text"
                      value={newHostIp}
                      onChange={(e) => setNewHostIp(e.target.value)}
                      placeholder={t("rules.dnsHostIpPlaceholder")}
                      className="glass-input font-mono-num w-40 rounded-xl px-2.5 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
                    />
                    <button
                      type="submit"
                      disabled={!newHostDomain.trim() || !newHostIp.trim()}
                      className="tactile glass-pill inline-flex items-center gap-1 rounded-full px-3 py-1.5 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{t("rules.add")}</span>
                    </button>
                  </form>

                  {dnsDraft.hosts.length > 0 && (
                    <div className="glass-well divide-y divide-[var(--glass-divider)] rounded-xl">
                      {dnsDraft.hosts.map((entry) => (
                        <div
                          key={entry.domain}
                          className="flex items-center justify-between gap-2 px-3 py-1.5 text-[12px]"
                        >
                          <div className="flex min-w-0 items-center gap-2 font-mono-num">
                            <span className="truncate font-medium text-[var(--text-primary)]">
                              {entry.domain}
                            </span>
                            <span className="text-[var(--text-muted)]">→</span>
                            <span className="text-[var(--text-secondary)]">
                              {entry.ip}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleRemoveHost(entry.domain)}
                            title={t("rules.delete")}
                            aria-label={t("rules.delete")}
                            className="tactile rounded-full p-1 text-[var(--text-muted)] hover:text-rose-600 dark:hover:text-rose-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-end gap-2">
                {dnsSavedFlash && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/14 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                    <Check className="h-3 w-3" />
                    <span>{t("rules.dnsSaved")}</span>
                  </span>
                )}
                <button
                  type="button"
                  disabled={savingDns}
                  onClick={() => void handleResetDNS()}
                  className="tactile glass-pill inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{t("rules.dnsReset")}</span>
                </button>
                <button
                  type="button"
                  disabled={savingDns}
                  onClick={() => void handleSaveDNS()}
                  className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-4 py-1.5 text-[12px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
                >
                  {savingDns ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Check className="h-3.5 w-3.5" />
                  )}
                  <span>{t("common.save")}</span>
                </button>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
