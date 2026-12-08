import type { ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  GitFork,
  LayoutGrid,
  ListFilter,
  Loader2,
  LockOpen,
  PencilLine,
  RefreshCw,
  Rss,
  ScanSearch,
  SlidersHorizontal,
} from "lucide-react";
import type { CoreStatus } from "../api/kite";
import { useI18n, type MessageKey } from "../i18n";
import { KiteLogo } from "./KiteLogo";

export type NavTab =
  | "activity"
  | "capture"
  | "decrypt"
  | "rewrite"
  | "overview"
  | "policies"
  | "rules"
  | "sources"
  | "settings";

interface AppShellProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  core: CoreStatus;
  version: string;
  helperVersion: string;
  helperNeedsUpdate: boolean;
  busyAction: string | null;
  onToggleSystemProxy: (enabled: boolean) => void;
  onToggleTUN: (enabled: boolean) => void;
  onInstallHelper: () => void;
  children: ReactNode;
}

interface NavItem {
  id: NavTab;
  labelKey: MessageKey;
  icon: typeof LayoutGrid;
}

const PROXY_NAV_ITEMS: NavItem[] = [
  { id: "policies", labelKey: "nav.policies", icon: GitFork },
  { id: "rules", labelKey: "nav.rules", icon: ListFilter },
  { id: "sources", labelKey: "nav.sources", icon: Rss },
];

const HTTP_NAV_ITEMS: NavItem[] = [
  { id: "capture", labelKey: "nav.capture", icon: ScanSearch },
  { id: "decrypt", labelKey: "nav.decrypt", icon: LockOpen },
  { id: "rewrite", labelKey: "nav.rewrite", icon: PencilLine },
];

/** 桌面主壳：复刻 Surge macOS 分组毛玻璃侧边栏与顶部浮动状态/接管胶囊栏。 */
export function AppShell({
  activeTab,
  onSelectTab,
  core,
  version,
  helperVersion,
  helperNeedsUpdate,
  busyAction,
  onToggleSystemProxy,
  onToggleTUN,
  onInstallHelper,
  children,
}: AppShellProps) {
  const { t } = useI18n();
  const isWindows =
    typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
  const isLinux =
    typeof navigator !== "undefined" &&
    /Linux/i.test(navigator.userAgent) &&
    !/Android/i.test(navigator.userAgent);
  const compactSidebarTop = isWindows || isLinux;
  const helperReady = core.helperInstalled && core.helperRunning;
  const isTunBusy = busyAction === "tun";
  const isSysProxyBusy = busyAction === "systemProxy";
  const isHelperBusy = busyAction === "helper";

  function renderNavButton(item: NavItem) {
    const Icon = item.icon;
    const active = activeTab === item.id;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onSelectTab(item.id)}
        className={`tactile group flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-[13px] font-medium ${
          active
            ? "glass-pill text-[var(--text-primary)]"
            : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
        }`}
      >
        <Icon
          className={`h-4 w-4 shrink-0 stroke-[1.75] ${
            active
              ? "text-[var(--text-primary)]"
              : "text-[var(--text-muted)] group-hover:text-[var(--text-secondary)]"
          }`}
        />
        <span className="truncate">{t(item.labelKey)}</span>
      </button>
    );
  }

  return (
    <div className="flex h-full w-full overflow-hidden bg-transparent text-[var(--text-primary)]">
      {/* 左侧 Surge macOS 风格毛玻璃侧边栏 */}
      <aside className="glass-sidebar flex w-[200px] shrink-0 flex-col">
        {/* macOS 顶部预留红绿灯安全区；Windows / Linux 无左侧红绿灯，仅保留紧凑拖拽间距 */}
        {compactSidebarTop ? (
          <div className="drag-region shrink-0 pt-3" />
        ) : (
          <div className="drag-region h-12 shrink-0" />
        )}

        {/* 分组导航 */}
        <nav className="no-drag min-h-0 flex-1 overflow-y-auto px-2.5 pt-1">
          <div className="space-y-0.5">
            {renderNavButton({
              id: "activity",
              labelKey: "nav.activity",
              icon: Activity,
            })}
            {renderNavButton({
              id: "overview",
              labelKey: "nav.overview",
              icon: LayoutGrid,
            })}
          </div>

          <div className="px-3 pb-1 pt-4 text-[11px] font-medium text-[var(--text-muted)]">
            {t("nav.groupProxies")}
          </div>
          <div className="space-y-0.5">
            {PROXY_NAV_ITEMS.map(renderNavButton)}
          </div>

          <div className="px-3 pb-1 pt-4 text-[11px] font-medium text-[var(--text-muted)]">
            {t("nav.groupHttp")}
          </div>
          <div className="space-y-0.5">
            {HTTP_NAV_ITEMS.map(renderNavButton)}
          </div>
        </nav>

        {/* 底部固定设置入口与品牌版本栏 */}
        <div className="no-drag border-t border-[var(--glass-divider)] px-2.5 pb-3 pt-2.5">
          {renderNavButton({
            id: "settings",
            labelKey: "nav.settings",
            icon: SlidersHorizontal,
          })}

          <div className="mt-2.5 flex items-center justify-between px-2.5 text-[11px] text-[var(--text-muted)]">
            <div className="flex min-w-0 items-center gap-2">
              <KiteLogo className="h-4 w-4 shrink-0 text-[var(--text-primary)]" />
              <span className="truncate font-semibold tracking-tight text-[var(--text-secondary)]">
                Kite
              </span>
              <span
                title={
                  helperReady
                    ? t("status.running")
                    : t("status.helperOffline")
                }
                className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${
                  helperReady ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
            </div>
            <span className="font-mono-num shrink-0 text-[10px]">
              {version}
            </span>
          </div>
        </div>
      </aside>

      {/* 右侧通透主画布与顶部浮动控制胶囊 */}
      <div className="glass-canvas flex min-w-0 flex-1 flex-col overflow-hidden">
        <header
          className={`drag-region flex h-12 shrink-0 items-center justify-between pt-1 ${
            isWindows ? "pl-6 pr-[152px]" : "px-6"
          }`}
        >
          {/* 左侧状态胶囊：服务离线时可直接点击触发安装 */}
          {!helperReady ? (
            <button
              type="button"
              disabled={isHelperBusy}
              onClick={onInstallHelper}
              title={t("topbar.installHelperHint")}
              className="no-drag tactile glass-pill inline-flex items-center gap-2 rounded-full px-3 py-1 text-[11px] font-medium text-amber-700 disabled:opacity-50 dark:text-amber-300"
            >
              {isHelperBusy ? (
                <Loader2 className="h-2.5 w-2.5 animate-spin" />
              ) : (
                <span className="h-2 w-2 rounded-full bg-amber-500" />
              )}
              <span>{t("status.helperOffline")}</span>
            </button>
          ) : (
            <div className="no-drag glass-pill inline-flex items-center gap-2 rounded-full px-3 py-1 text-[11px] font-medium text-[var(--text-secondary)]">
              <span
                className={`h-2 w-2 rounded-full ${
                  core.running
                    ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.55)]"
                    : "bg-zinc-400 dark:bg-zinc-500"
                }`}
              />
              <span>
                {core.running ? t("status.active") : t("status.stopped")}
              </span>
            </div>
          )}

          {/* 右侧 Surge macOS 标志性双浮动接管开关胶囊 */}
          <div className="no-drag flex items-center gap-2">
            <button
              type="button"
              disabled={isSysProxyBusy || !helperReady}
              onClick={() => onToggleSystemProxy(!core.systemProxyEnabled)}
              aria-pressed={core.systemProxyEnabled}
              className="tactile glass-pill inline-flex items-center gap-2 rounded-full px-3 py-1 text-[11px] font-medium text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isSysProxyBusy ? (
                <Loader2 className="h-2.5 w-2.5 animate-spin text-[var(--text-muted)]" />
              ) : (
                <span
                  className={`h-2 w-2 rounded-full transition-colors ${
                    core.systemProxyEnabled
                      ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.55)]"
                      : "bg-zinc-400/70 dark:bg-zinc-500/70"
                  }`}
                />
              )}
              <span>{t("topbar.systemProxy")}</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => onToggleTUN(!core.tunEnabled)}
              aria-pressed={core.tunEnabled}
              className="tactile glass-pill inline-flex items-center gap-2 rounded-full px-3 py-1 text-[11px] font-medium text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isTunBusy ? (
                <Loader2 className="h-2.5 w-2.5 animate-spin text-[var(--text-muted)]" />
              ) : (
                <span
                  className={`h-2 w-2 rounded-full transition-colors ${
                    core.tunEnabled
                      ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.55)]"
                      : "bg-zinc-400/70 dark:bg-zinc-500/70"
                  }`}
                />
              )}
              <span>{t("topbar.tunMode")}</span>
            </button>
          </div>
        </header>

        <main
          className={
            activeTab === "capture"
              ? "flex min-h-0 flex-1 flex-col overflow-hidden px-4 pb-4 pt-1"
              : "min-h-0 flex-1 overflow-y-auto px-6 pb-8 pt-2"
          }
        >
          <div
            className={
              activeTab === "capture"
                ? "flex min-h-0 flex-1 flex-col"
                : "mx-auto max-w-4xl"
            }
          >
            {helperNeedsUpdate && (
              <div className="glass-card mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl border-amber-500/35 px-4 py-2.5">
                <div className="flex min-w-0 items-center gap-2.5 text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span className="text-[12px] font-semibold">
                    {t("banner.helperUpdateTitle")}
                  </span>
                  {helperVersion && (
                    <span className="font-mono-num truncate rounded-full bg-amber-500/12 px-2 py-0.5 text-[11px] font-medium">
                      {helperVersion} → {version}
                    </span>
                  )}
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
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  <span>{t("banner.updateHelper")}</span>
                </button>
              </div>
            )}
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
