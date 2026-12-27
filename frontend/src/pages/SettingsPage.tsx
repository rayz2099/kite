import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Download,
  FileCode2,
  FolderOpen,
  Gauge,
  Globe,
  Hash,
  Languages,
  Loader2,
  Monitor,
  Moon,
  Network,
  Palette,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
  Wifi,
  Wrench,
  Zap,
} from "lucide-react";
import type {
  CoreStatus,
  LogLevel,
  LogSource,
  Settings,
  ThemePref,
  UpdateInfo,
  UpdateSettingsRequest,
} from "../api/kite";
import { getLANIPs } from "../api/kite";
import { AgentSettingsSection } from "../components/AgentSettingsSection";
import { GlassSwitch } from "../components/GlassSwitch";
import { KiteLogo } from "../components/KiteLogo";
import { VPNCompatCard } from "../components/VPNCompatCard";
import { useI18n, type LocalePref, type MessageKey } from "../i18n";

interface SettingsPageProps {
  settings: Settings;
  core: CoreStatus;
  busyAction: string | null;
  highlightHelper?: number;
  updateInfo: UpdateInfo | null;
  updateError: string | null;
  checkingUpdate: boolean;
  onUpdateSettings: (req: UpdateSettingsRequest) => Promise<void>;
  onToggleTUN: (enabled: boolean) => void;
  onToggleSystemProxy: (enabled: boolean) => void;
  onInstallHelper: () => void;
  onUninstallHelper: () => void;
  onOpenLogDir: () => void;
  onFetchLogs: (source: LogSource) => Promise<string[]>;
  onCheckUpdate: (useProxy: boolean) => void;
  onInstallUpdate: () => void;
}

const THEME_OPTIONS: Array<{
  value: ThemePref;
  labelKey: MessageKey;
  icon: typeof Monitor;
}> = [
  { value: "system", labelKey: "settings.themeSystem", icon: Monitor },
  { value: "light", labelKey: "settings.themeLight", icon: Sun },
  { value: "dark", labelKey: "settings.themeDark", icon: Moon },
];

const LOG_LEVELS: Array<{ value: LogLevel; labelKey: MessageKey }> = [
  { value: "error", labelKey: "settings.logError" },
  { value: "info", labelKey: "settings.logInfo" },
  { value: "debug", labelKey: "settings.logDebug" },
];

const UPDATE_INTERVAL_OPTIONS = [1, 6, 12, 24] as const;

type SettingsTab = "general" | "proxy" | "agent" | "service";

const SETTINGS_TABS: Array<{
  id: SettingsTab;
  labelKey: MessageKey;
  icon: typeof Monitor;
}> = [
  { id: "general", labelKey: "settings.tabGeneral", icon: SlidersHorizontal },
  { id: "proxy", labelKey: "settings.tabProxy", icon: Network },
  { id: "agent", labelKey: "settings.tabAgent", icon: Bot },
  { id: "service", labelKey: "settings.tabService", icon: Wrench },
];

/** 设置页：采用 macOS System Settings 四分组毛玻璃卡片，图标优先且零冗长文案。 */
export function SettingsPage({
  settings,
  core,
  busyAction,
  highlightHelper,
  updateInfo,
  updateError,
  checkingUpdate,
  onUpdateSettings,
  onToggleTUN,
  onToggleSystemProxy,
  onInstallHelper,
  onUninstallHelper,
  onOpenLogDir,
  onFetchLogs,
  onCheckUpdate,
  onInstallUpdate,
}: SettingsPageProps) {
  const { localePref, setLocalePref, t } = useI18n();
  const [portDraft, setPortDraft] = useState(String(settings.mixedPort || 1088));
  const [confirmUninstall, setConfirmUninstall] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [logSource, setLogSource] = useState<LogSource>("gui");
  const [logLines, setLogLines] = useState<string[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [helperHighlighted, setHelperHighlighted] = useState(false);
  const [lanIps, setLanIps] = useState<string[]>(settings.lanIps ?? []);
  const [copiedLanAddr, setCopiedLanAddr] = useState(false);
  const [activeTab, setActiveTab] = useState<SettingsTab>("general");
  const helperRowRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setPortDraft(String(settings.mixedPort || 1088));
  }, [settings.mixedPort]);

  useEffect(() => {
    if (settings.lanIps && settings.lanIps.length > 0) {
      setLanIps(settings.lanIps);
    }
  }, [settings.lanIps]);

  useEffect(() => {
    if (!settings.allowLan) {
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
  }, [settings.allowLan]);

  function handleCopyLanAddr(addr: string) {
    void navigator.clipboard.writeText(addr).then(() => {
      setCopiedLanAddr(true);
      setTimeout(() => setCopiedLanAddr(false), 1500);
    });
  }

  /** 收到引导信号后自动切至服务 Tab，平滑滚动到后台服务行并施加 2 秒高亮。 */
  useEffect(() => {
    if (!highlightHelper) {
      return;
    }
    setActiveTab("service");
    setHelperHighlighted(true);
    const frameId = requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        helperRowRef.current?.scrollIntoView({
          behavior: "smooth",
          block: "center",
        });
      });
    });
    const timerId = window.setTimeout(() => {
      setHelperHighlighted(false);
    }, 2000);
    return () => {
      cancelAnimationFrame(frameId);
      window.clearTimeout(timerId);
    };
  }, [highlightHelper]);

  const helperReady = core.helperInstalled && core.helperRunning;
  const isSettingsBusy = busyAction === "settings";
  const isHelperBusy = busyAction === "helper";
  const isInstallingUpdate = busyAction === "install-update";

  const parsedPort = Number.parseInt(portDraft, 10);
  const portValid =
    Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535;
  const portDirty = portValid && parsedPort !== settings.mixedPort;

  const languageOptions: Array<{ value: LocalePref; label: string }> = [
    { value: "system", label: t("settings.langAuto") },
    { value: "zh", label: "中文" },
    { value: "en", label: "EN" },
  ];

  async function commitPort() {
    if (!portDirty) {
      setPortDraft(String(settings.mixedPort || 1088));
      return;
    }
    await onUpdateSettings({ mixedPort: parsedPort });
  }

  async function handleLanguageChange(next: LocalePref) {
    setLocalePref(next);
    await onUpdateSettings({ language: next });
  }

  async function loadLogs(source: LogSource) {
    setLoadingLogs(true);
    try {
      const lines = await onFetchLogs(source);
      setLogLines(lines);
    } finally {
      setLoadingLogs(false);
    }
  }

  function handleToggleLogs() {
    const nextOpen = !logsOpen;
    setLogsOpen(nextOpen);
    if (nextOpen) {
      void loadLogs(logSource);
    }
  }

  function handleSwitchLogSource(source: LogSource) {
    setLogSource(source);
    void loadLogs(source);
  }

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="page-title">{t("settings.title")}</h1>

        <div
          role="tablist"
          aria-label={t("settings.title")}
          className="glass-well inline-flex flex-wrap items-center gap-0.5 rounded-2xl p-1"
        >
          {SETTINGS_TABS.map((tab) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setActiveTab(tab.id)}
                className={`tactile inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[12px] font-semibold transition-colors ${
                  selected
                    ? "glass-pill text-[var(--text-primary)]"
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

      {/* 1. 外观与语言（通用 Tab） */}
      {activeTab === "general" && (
      <section className="space-y-2">
        <h2 className="meta-label px-1">{t("settings.groupAppearance")}</h2>
        <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Palette className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.theme")}</span>
            </div>
            <div className="glass-well inline-flex rounded-xl p-0.5">
              {THEME_OPTIONS.map((opt) => {
                const Icon = opt.icon;
                const active = (settings.theme || "system") === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    disabled={isSettingsBusy}
                    title={t(opt.labelKey)}
                    onClick={() =>
                      void onUpdateSettings({ theme: opt.value })
                    }
                    className={`tactile inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      active
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    <span>{t(opt.labelKey)}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Languages className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.language")}</span>
            </div>
            <div className="glass-well inline-flex rounded-xl p-0.5">
              {languageOptions.map((opt) => {
                const active = localePref === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    disabled={isSettingsBusy}
                    onClick={() => void handleLanguageChange(opt.value)}
                    className={`tactile rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      active
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>
      )}

      {/* 2. 代理接管（本地优先覆盖订阅模板） */}
      {activeTab === "proxy" && (
      <div className="space-y-5">
      <section className="space-y-2">
        <h2 className="meta-label px-1">{t("settings.groupProxy")}</h2>
        <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Network className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.tun")}</span>
            </div>
            <GlassSwitch
              checked={core.tunEnabled}
              disabled={busyAction !== null}
              label={t("settings.tun")}
              onChange={onToggleTUN}
            />
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Globe className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.systemProxy")}</span>
            </div>
            <GlassSwitch
              checked={core.systemProxyEnabled}
              disabled={busyAction === "systemProxy" || !helperReady}
              label={t("settings.systemProxy")}
              onChange={onToggleSystemProxy}
            />
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Wifi className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.allowLan")}</span>
            </div>
            <div className="flex items-center gap-2.5">
              {settings.allowLan && lanIps[0] && (
                <button
                  type="button"
                  onClick={() =>
                    handleCopyLanAddr(
                      `${lanIps[0]}:${settings.mixedPort || 1088}`,
                    )
                  }
                  title={
                    lanIps.length > 1
                      ? lanIps
                          .map((ip) => `${ip}:${settings.mixedPort || 1088}`)
                          .join(" / ")
                      : t("settings.copyLanAddr")
                  }
                  aria-label={t("settings.copyLanAddr")}
                  className="glass-pill tactile inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 font-mono text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)]"
                >
                  <span>{`${lanIps[0]}:${settings.mixedPort || 1088}`}</span>
                  {copiedLanAddr ? (
                    <Check className="h-3 w-3 text-emerald-500" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              )}
              <GlassSwitch
                checked={settings.allowLan}
                disabled={isSettingsBusy}
                label={t("settings.allowLan")}
                onChange={(next) => void onUpdateSettings({ allowLan: next })}
              />
            </div>
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Zap className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.preferIpv6")}</span>
            </div>
            <GlassSwitch
              checked={settings.preferIpv6}
              disabled={isSettingsBusy}
              label={t("settings.preferIpv6")}
              onChange={(next) => void onUpdateSettings({ preferIpv6: next })}
            />
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Hash className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.mixedPort")}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <input
                type="number"
                min={1024}
                max={65535}
                value={portDraft}
                onChange={(e) => setPortDraft(e.target.value)}
                onBlur={() => void commitPort()}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.currentTarget.blur();
                  }
                }}
                aria-label={t("settings.mixedPort")}
                className={`glass-input font-mono-num w-24 rounded-xl px-2.5 py-1 text-right text-[12px] font-semibold ${
                  !portValid ? "border-rose-500/70" : ""
                }`}
              />
              {portDirty && (
                <button
                  type="button"
                  disabled={isSettingsBusy}
                  onClick={() => void commitPort()}
                  title={t("common.save")}
                  aria-label={t("common.save")}
                  className="tactile flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500 text-white hover:bg-emerald-600 disabled:opacity-45"
                >
                  <Check className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>
      </section>
      <VPNCompatCard
        settings={settings}
        busy={isSettingsBusy}
        onUpdateSettings={onUpdateSettings}
      />
      </div>
      )}

      {/* 3. 系统（属于通用 Tab） */}
      {activeTab === "general" && (
      <section className="space-y-2">
        <h2 className="meta-label px-1">{t("settings.groupSystem")}</h2>
        <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Power className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.launchAtLogin")}</span>
            </div>
            <GlassSwitch
              checked={settings.launchAtLogin}
              disabled={isSettingsBusy}
              label={t("settings.launchAtLogin")}
              onChange={(next) =>
                void onUpdateSettings({ launchAtLogin: next })
              }
            />
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Zap className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.autoStartProxy")}</span>
            </div>
            <GlassSwitch
              checked={settings.autoStartProxy}
              disabled={isSettingsBusy}
              label={t("settings.autoStartProxy")}
              onChange={(next) =>
                void onUpdateSettings({ autoStartProxy: next })
              }
            />
          </div>

          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Gauge className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.showTraySpeed")}</span>
            </div>
            <GlassSwitch
              checked={settings.showTraySpeed}
              disabled={isSettingsBusy}
              label={t("settings.showTraySpeed")}
              onChange={(next) =>
                void onUpdateSettings({ showTraySpeed: next })
              }
            />
          </div>
        </div>
      </section>
      )}

      {/* 4. Agent 接入（MCP & Skill，置于服务与自动更新之前） */}
      {activeTab === "agent" && <AgentSettingsSection />}

      {/* 5. 服务、日志与自动更新 */}
      {activeTab === "service" && (
      <section className="space-y-2">
        <h2 className="meta-label px-1">{t("settings.groupDiagnostics")}</h2>
        <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
          {/* Helper 状态与安装/卸载 */}
          <div
            ref={helperRowRef}
            className={`flex flex-wrap items-center justify-between gap-3 rounded-t-2xl px-4 py-3 transition-shadow duration-300 ${
              helperHighlighted ? "ring-2 ring-amber-400/70" : ""
            }`}
          >
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              {helperReady ? (
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-amber-500" />
              )}
              <span>{t("settings.helper")}</span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  helperReady
                    ? "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300"
                    : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                }`}
              >
                {helperReady
                  ? t("status.running")
                  : core.helperInstalled
                    ? t("status.stopped")
                    : t("status.notInstalled")}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={isHelperBusy}
                onClick={onInstallHelper}
                title={
                  core.helperInstalled
                    ? t("settings.reinstall")
                    : t("settings.install")
                }
                className="tactile glass-pill inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
              >
                {isHelperBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : core.helperInstalled ? (
                  <RefreshCw className="h-3.5 w-3.5" />
                ) : (
                  <Download className="h-3.5 w-3.5" />
                )}
                <span>
                  {core.helperInstalled
                    ? t("settings.reinstall")
                    : t("settings.install")}
                </span>
              </button>

              {core.helperInstalled &&
                (confirmUninstall ? (
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={isHelperBusy}
                      onClick={() => {
                        setConfirmUninstall(false);
                        onUninstallHelper();
                      }}
                      className="tactile rounded-full bg-rose-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-700"
                    >
                      {t("common.confirm")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmUninstall(false)}
                      className="tactile glass-pill rounded-full px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)]"
                    >
                      {t("common.cancel")}
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    disabled={isHelperBusy}
                    onClick={() => setConfirmUninstall(true)}
                    title={t("settings.uninstall")}
                    aria-label={t("settings.uninstall")}
                    className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-rose-600 disabled:opacity-45 dark:hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                ))}
            </div>
          </div>

          {/* 日志级别 */}
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <FileCode2 className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.logLevel")}</span>
            </div>
            <div className="glass-well inline-flex rounded-xl p-0.5">
              {LOG_LEVELS.map((lvl) => {
                const active = (settings.logLevel || "error") === lvl.value;
                return (
                  <button
                    key={lvl.value}
                    type="button"
                    disabled={isSettingsBusy}
                    onClick={() =>
                      void onUpdateSettings({ logLevel: lvl.value })
                    }
                    className={`tactile rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      active
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {t(lvl.labelKey)}
                  </button>
                );
              })}
            </div>
          </div>

          {/* 日志目录与可折叠日志查看器 */}
          <div className="px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 text-[13px] font-medium">
                <Terminal className="h-4 w-4 text-[var(--text-secondary)]" />
                <span>{t("settings.logs")}</span>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={onOpenLogDir}
                  title={settings.logDir || t("settings.openLogDir")}
                  className="tactile glass-pill inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--text-primary)]"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("settings.openLogDir")}</span>
                </button>

                <button
                  type="button"
                  onClick={handleToggleLogs}
                  aria-expanded={logsOpen}
                  className="tactile glass-pill inline-flex items-center gap-1 rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--text-primary)]"
                >
                  <span>{t("settings.recentLogs")}</span>
                  {logsOpen ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            {logsOpen && (
              <div className="mt-3 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="glass-well inline-flex rounded-xl p-0.5">
                    {(["gui", "helper"] as LogSource[]).map((src) => {
                      const active = logSource === src;
                      return (
                        <button
                          key={src}
                          type="button"
                          onClick={() => handleSwitchLogSource(src)}
                          className={`tactile rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                            active
                              ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                              : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          {src === "gui"
                            ? t("settings.logGui")
                            : t("settings.logHelper")}
                        </button>
                      );
                    })}
                  </div>

                  <button
                    type="button"
                    disabled={loadingLogs}
                    onClick={() => void loadLogs(logSource)}
                    title={t("settings.refreshLogs")}
                    aria-label={t("settings.refreshLogs")}
                    className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${
                        loadingLogs ? "animate-spin" : ""
                      }`}
                    />
                  </button>
                </div>

                <pre className="glass-well font-mono-num selectable max-h-56 overflow-auto rounded-xl p-3 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                  {logLines.length > 0
                    ? logLines.join("\n")
                    : t("settings.noLogs")}
                </pre>
              </div>
            )}
          </div>

          {/* 定时自动检查更新 */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div className="flex items-center gap-2.5 text-[13px] font-medium">
              <Clock className="h-4 w-4 text-[var(--text-secondary)]" />
              <span>{t("settings.autoCheckUpdate")}</span>
            </div>
            <div className="flex items-center gap-2.5">
              {settings.autoCheckUpdate && (
                <div className="relative inline-flex items-center">
                  <select
                    value={settings.updateIntervalHours || 6}
                    disabled={isSettingsBusy}
                    onChange={(e) =>
                      void onUpdateSettings({
                        updateIntervalHours: Number.parseInt(e.target.value, 10),
                      })
                    }
                    aria-label={t("settings.updateInterval")}
                    title={t("settings.updateInterval")}
                    className="glass-input font-mono-num cursor-pointer appearance-none rounded-xl py-1 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
                  >
                    {UPDATE_INTERVAL_OPTIONS.map((hours) => (
                      <option key={hours} value={hours}>
                        {t("settings.intervalHours", { hours })}
                      </option>
                    ))}
                  </select>
                  <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                </div>
              )}
              <GlassSwitch
                checked={settings.autoCheckUpdate}
                disabled={isSettingsBusy}
                label={t("settings.autoCheckUpdate")}
                onChange={(next) =>
                  void onUpdateSettings({ autoCheckUpdate: next })
                }
              />
            </div>
          </div>

          {/* 底部品牌版本与 GitHub Release 检查更新行 */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12px] text-[var(--text-muted)]">
            <div className="flex items-center gap-2">
              <KiteLogo className="h-4 w-4 text-[var(--text-primary)]" />
              <span className="font-semibold text-[var(--text-secondary)]">
                Kite
              </span>
              <span className="font-mono-num">
                {settings.version || "v0.0.3"}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              {updateInfo?.hasUpdate && (
                <button
                  type="button"
                  disabled={isInstallingUpdate || checkingUpdate}
                  onClick={onInstallUpdate}
                  title={`${t("settings.installUpdate")} ${updateInfo.latestVersion}`}
                  className="tactile inline-flex items-center gap-1.5 rounded-full bg-sky-500/15 px-3 py-1 text-[11px] font-semibold text-sky-700 hover:bg-sky-500/24 disabled:opacity-45 dark:text-sky-300"
                >
                  {isInstallingUpdate ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Download className="h-3 w-3" />
                  )}
                  <span>
                    {isInstallingUpdate
                      ? t("settings.installingUpdate")
                      : t("settings.installUpdate")}
                  </span>
                  {!isInstallingUpdate && (
                    <span className="font-mono-num opacity-80">
                      {updateInfo.latestVersion}
                    </span>
                  )}
                </button>
              )}

              {updateError && !checkingUpdate && (
                <span
                  title={updateError}
                  className="inline-flex max-w-[240px] items-center gap-1 truncate rounded-full bg-rose-500/14 px-2.5 py-1 text-[11px] font-medium text-rose-700 dark:text-rose-300"
                >
                  <AlertCircle className="h-3 w-3 shrink-0" />
                  <span className="truncate">{updateError}</span>
                </span>
              )}

              {updateInfo && !updateInfo.hasUpdate && !updateError && (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/14 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                  <CheckCircle2 className="h-3 w-3" />
                  <span>{t("settings.upToDate")}</span>
                </span>
              )}

              <button
                type="button"
                disabled={checkingUpdate || isInstallingUpdate}
                onClick={() => onCheckUpdate(core.running)}
                title={t("settings.checkUpdate")}
                className="tactile glass-pill inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
              >
                {checkingUpdate ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <RefreshCw className="h-3 w-3" />
                )}
                <span>
                  {checkingUpdate
                    ? t("settings.checkingUpdate")
                    : t("settings.checkUpdate")}
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>
      )}
    </div>
  );
}
