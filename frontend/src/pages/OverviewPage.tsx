import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  GitBranch,
  GitFork,
  Globe,
  Loader2,
  Network,
  Play,
  Rss,
  Shield,
  Square,
} from "lucide-react";
import type { CoreStatus, OutboundMode, SubscriptionItem } from "../api/kite";
import { getLANIPs } from "../api/kite";
import type { NavTab } from "../components/AppShell";
import { GlassSwitch } from "../components/GlassSwitch";
import { useI18n, type MessageKey } from "../i18n";

interface OverviewPageProps {
  core: CoreStatus;
  mixedPort: number;
  allowLan: boolean;
  lanIps?: string[];
  activeSub: SubscriptionItem | undefined;
  totalNodes: number;
  busyAction: string | null;
  onStartCore: () => void;
  onStopCore: () => void;
  onToggleTUN: (enabled: boolean) => void;
  onToggleSystemProxy: (enabled: boolean) => void;
  onSetMode: (mode: OutboundMode) => void;
  onInstallHelper: () => void;
  onNavigate: (tab: NavTab) => void;
}

const OUTBOUND_MODES: Array<{
  value: OutboundMode;
  labelKey: MessageKey;
  icon: typeof GitBranch;
}> = [
  { value: "rule", labelKey: "mode.rule", icon: GitBranch },
  { value: "global", labelKey: "mode.global", icon: Globe },
  { value: "direct", labelKey: "mode.direct", icon: ArrowUpRight },
];

/** 总览页：按 Surge macOS 节奏编排顶部元数据条与 Apple Liquid Glass 便当卡片。 */
export function OverviewPage({
  core,
  mixedPort,
  allowLan,
  lanIps: initialLanIps,
  activeSub,
  totalNodes,
  busyAction,
  onStartCore,
  onStopCore,
  onToggleTUN,
  onToggleSystemProxy,
  onSetMode,
  onInstallHelper,
  onNavigate,
}: OverviewPageProps) {
  const { t } = useI18n();
  const [lanIps, setLanIps] = useState<string[]>(initialLanIps ?? []);
  const [copiedAddr, setCopiedAddr] = useState(false);

  useEffect(() => {
    if (initialLanIps && initialLanIps.length > 0) {
      setLanIps(initialLanIps);
    }
  }, [initialLanIps]);

  useEffect(() => {
    if (!allowLan) {
      return;
    }
    let active = true;
    void getLANIPs()
      .then((ips) => {
        if (active && ips.length > 0) {
          setLanIps(ips);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [allowLan]);

  const helperReady = core.helperInstalled && core.helperRunning;
  const isCoreBusy = busyAction === "start" || busyAction === "stop";
  const isSysProxyBusy = busyAction === "systemProxy";
  const isHelperBusy = busyAction === "helper";

  const activeModeMeta =
    OUTBOUND_MODES.find((m) => m.value === core.mode) ?? OUTBOUND_MODES[0];
  const profileName =
    activeSub?.name || core.activeProfileName || t("common.none");
  const primaryLanIp = lanIps[0];
  const listenHost = allowLan ? (primaryLanIp ?? "0.0.0.0") : "127.0.0.1";
  const listenAddr = `${listenHost}:${mixedPort}`;
  const lanTooltip =
    allowLan && lanIps.length > 1
      ? lanIps.map((ip) => `${ip}:${mixedPort}`).join(" / ")
      : listenAddr;
  const nodeCount = activeSub?.nodeCount ?? totalNodes;

  /** 复制当前展示的代理监听地址（allowLan 开启时优先复制真实局域网 IP:端口）。 */
  function handleCopyListenAddr() {
    void navigator.clipboard.writeText(listenAddr).then(() => {
      setCopiedAddr(true);
      setTimeout(() => setCopiedAddr(false), 1500);
    });
  }

  /** 点击元数据条中的出站模式时循环切换，减少跳转步骤。 */
  function cycleOutboundMode() {
    const idx = OUTBOUND_MODES.findIndex((m) => m.value === core.mode);
    const next = OUTBOUND_MODES[(idx + 1) % OUTBOUND_MODES.length];
    onSetMode(next.value);
  }

  return (
    <div className="space-y-5">
      {/* 页面标题与主启停按钮 */}
      <header className="flex items-center justify-between gap-4">
        <h1 className="page-title">{t("overview.title")}</h1>

        <button
          type="button"
          disabled={busyAction !== null}
          onClick={core.running ? onStopCore : onStartCore}
          className={`tactile inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-[12px] font-semibold disabled:cursor-not-allowed disabled:opacity-45 ${
            core.running
              ? "glass-pill text-[var(--text-primary)]"
              : "bg-zinc-900 text-white shadow-sm hover:bg-zinc-800 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
          }`}
        >
          {isCoreBusy ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : core.running ? (
            <Square className="h-3 w-3 fill-current" />
          ) : (
            <Play className="h-3 w-3 fill-current" />
          )}
          <span>{core.running ? t("overview.stop") : t("overview.start")}</span>
        </button>
      </header>

      {/* Surge macOS 风格 4 列横向元数据条 */}
      <section className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="min-w-0">
          <div className="meta-label">{t("overview.metaProfile")}</div>
          <div
            className="mt-0.5 truncate text-[14px] font-semibold text-[var(--text-primary)]"
            title={profileName}
          >
            {profileName}
          </div>
        </div>

        <div className="min-w-0">
          <div className="meta-label">{t("overview.metaMode")}</div>
          <button
            type="button"
            disabled={busyAction === "mode"}
            onClick={cycleOutboundMode}
            className="tactile mt-0.5 inline-flex items-center gap-1.5 text-[14px] font-semibold text-[var(--text-primary)] hover:opacity-80 disabled:opacity-45"
          >
            <span>{t(activeModeMeta.labelKey)}</span>
          </button>
        </div>

        <div className="min-w-0">
          <div className="meta-label">{t("overview.metaPort")}</div>
          <div className="mt-0.5 flex items-center gap-1.5">
            <span
              title={lanTooltip}
              className="font-mono-num truncate text-[14px] font-semibold text-[var(--text-primary)]"
            >
              {listenAddr}
            </span>
            <button
              type="button"
              onClick={handleCopyListenAddr}
              title={allowLan ? t("settings.copyLanAddr") : t("common.copy")}
              aria-label={allowLan ? t("settings.copyLanAddr") : t("common.copy")}
              className="tactile inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
            >
              {copiedAddr ? (
                <Check className="h-3 w-3 text-emerald-500" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
            </button>
          </div>
        </div>

        <div className="min-w-0">
          <div className="meta-label">{t("overview.metaCore")}</div>
          <div className="mt-0.5 flex items-center gap-1.5 text-[14px] font-semibold text-[var(--text-primary)]">
            <span
              className={`h-2 w-2 rounded-full ${
                core.running
                  ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.55)]"
                  : "bg-zinc-400 dark:bg-zinc-500"
              }`}
            />
            <span>
              {core.running ? t("status.running") : t("status.stopped")}
            </span>
          </div>
        </div>
      </section>

      {/* 后台服务离线紧凑提示条 */}
      {!helperReady && (
        <div className="glass-card flex items-center justify-between gap-3 rounded-2xl border-amber-500/35 px-4 py-3">
          <div className="flex items-center gap-2.5 text-amber-700 dark:text-amber-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="text-[13px] font-semibold">
              {t("overview.helperRequired")}
            </span>
          </div>
          <button
            type="button"
            disabled={isHelperBusy}
            onClick={onInstallHelper}
            className="tactile inline-flex shrink-0 items-center gap-1.5 rounded-full bg-amber-500 px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-amber-600 disabled:opacity-45 dark:text-zinc-950 dark:hover:bg-amber-400"
          >
            {isHelperBusy ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Shield className="h-3.5 w-3.5" />
            )}
            <span>{t("overview.installHelper")}</span>
          </button>
        </div>
      )}

      {/* 2 列 Apple Liquid Glass 便当控制卡片 */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* TUN 模式卡片 */}
        <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-[var(--text-secondary)]" />
              <span className="meta-label">{t("overview.tunTitle")}</span>
            </div>
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                core.tunEnabled
                  ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.6)]"
                  : "bg-zinc-400/50 dark:bg-zinc-500/50"
              }`}
            />
          </div>

          <div className="mt-5 flex items-end justify-between gap-3">
            <div className="text-[24px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
              {core.tunEnabled ? t("status.on") : t("status.off")}
            </div>
            <GlassSwitch
              checked={core.tunEnabled}
              disabled={busyAction !== null}
              label={t("overview.tunTitle")}
              onChange={onToggleTUN}
            />
          </div>
        </section>

        {/* 系统代理卡片（独立于 TUN） */}
        <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-[var(--text-secondary)]" />
              <span className="meta-label">
                {t("overview.systemProxyTitle")}
              </span>
            </div>
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                core.systemProxyEnabled
                  ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.6)]"
                  : "bg-zinc-400/50 dark:bg-zinc-500/50"
              }`}
            />
          </div>

          <div className="mt-5 flex items-end justify-between gap-3">
            <div>
              <div className="text-[24px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
                {core.systemProxyEnabled ? t("status.on") : t("status.off")}
              </div>
              <div className="font-mono-num mt-1.5 text-[11px] text-[var(--text-muted)]">
                {listenHost}:{mixedPort}
              </div>
            </div>
            <GlassSwitch
              checked={core.systemProxyEnabled}
              disabled={isSysProxyBusy || !helperReady}
              label={t("overview.systemProxyTitle")}
              onChange={onToggleSystemProxy}
            />
          </div>
        </section>

        {/* 出站模式分段控制卡片 */}
        <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <GitBranch className="h-4 w-4 text-[var(--text-secondary)]" />
              <span className="meta-label">{t("overview.modeTitle")}</span>
            </div>
            <span className="text-[12px] font-semibold text-[var(--text-secondary)]">
              {t(activeModeMeta.labelKey)}
            </span>
          </div>

          <div className="glass-well mt-5 grid grid-cols-3 gap-1 rounded-xl p-1">
            {OUTBOUND_MODES.map((item) => {
              const Icon = item.icon;
              const active = core.mode === item.value;
              return (
                <button
                  key={item.value}
                  type="button"
                  disabled={busyAction === "mode"}
                  onClick={() => onSetMode(item.value)}
                  className={`tactile flex items-center justify-center gap-1.5 rounded-lg px-2 py-2 text-[12px] font-semibold disabled:opacity-45 ${
                    active
                      ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span>{t(item.labelKey)}</span>
                </button>
              );
            })}
          </div>
        </section>

        {/* 当前配置档卡片 */}
        <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Rss className="h-4 w-4 text-[var(--text-secondary)]" />
              <span className="meta-label">{t("overview.profileTitle")}</span>
            </div>
            <div className="flex items-center gap-1.5">
              {activeSub?.applied && (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/14 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  <span>{t("badge.applied")}</span>
                </span>
              )}
            </div>
          </div>

          <div className="mt-4 flex items-end justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-baseline gap-2">
                <span className="tabular-nums text-[28px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
                  {nodeCount}
                </span>
                <span className="text-[12px] font-medium text-[var(--text-muted)]">
                  {t("overview.nodes")}
                </span>
              </div>
              <div
                className="mt-1.5 truncate text-[12px] font-medium text-[var(--text-secondary)]"
                title={profileName}
              >
                {profileName}
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                onClick={() => onNavigate("policies")}
                title={t("nav.policies")}
                aria-label={t("nav.policies")}
                className="tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <GitFork className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate("sources")}
                title={t("nav.sources")}
                aria-label={t("nav.sources")}
                className="tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <Rss className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
