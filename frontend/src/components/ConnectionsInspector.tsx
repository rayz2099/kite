import { memo, useMemo, useState } from "react";
import { Check, Loader2, Network, Search, X } from "lucide-react";
import type { ConnectionSummary, RuleAction } from "../api/kite";
import { useI18n, type MessageKey } from "../i18n";

type ConnectionView = "active" | "recent";

interface ConnectionsInspectorProps {
  connections: ConnectionSummary[];
  recentConnections: ConnectionSummary[];
  onQuickAddRule: (host: string, action: RuleAction) => Promise<void>;
}

const QUICK_ACTIONS: Array<{
  action: RuleAction;
  labelKey: MessageKey;
  hoverClass: string;
}> = [
  {
    action: "direct",
    labelKey: "rules.actionDirect",
    hoverClass:
      "hover:bg-emerald-500/15 hover:text-emerald-700 dark:hover:text-emerald-300",
  },
  {
    action: "proxy",
    labelKey: "rules.actionProxy",
    hoverClass:
      "hover:bg-sky-500/15 hover:text-sky-700 dark:hover:text-sky-300",
  },
  {
    action: "reject",
    labelKey: "rules.actionReject",
    hoverClass:
      "hover:bg-rose-500/15 hover:text-rose-700 dark:hover:text-rose-300",
  },
];

/** 格式化单条连接流量字节数，保持表格列等宽紧凑。 */
function formatCompactBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const units = ["B", "K", "M", "G", "T"];
  let idx = 0;
  let val = safe;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const text =
    idx === 0
      ? Math.round(val).toString()
      : val >= 100
        ? val.toFixed(0)
        : val >= 10
          ? val.toFixed(1)
          : val.toFixed(2);
  return `${text}${units[idx]}`;
}

/** Surge 风格可搜索连接明细检查器：支持活跃/最近切换、多维过滤与一键添加分流规则；使用 memo 隔离父组件无关重渲染。 */
export const ConnectionsInspector = memo(function ConnectionsInspector({
  connections,
  recentConnections,
  onQuickAddRule,
}: ConnectionsInspectorProps) {
  const { t } = useI18n();
  const [view, setView] = useState<ConnectionView>("active");
  const [query, setQuery] = useState("");
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [savedKey, setSavedKey] = useState<string | null>(null);

  const sourceList = view === "active" ? connections : recentConnections;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return sourceList;
    }
    return sourceList.filter((conn) => {
      const chainText = (conn.chain ?? []).join(" ").toLowerCase();
      return (
        conn.host.toLowerCase().includes(q) ||
        conn.process.toLowerCase().includes(q) ||
        conn.rule.toLowerCase().includes(q) ||
        conn.outbound.toLowerCase().includes(q) ||
        chainText.includes(q)
      );
    });
  }, [sourceList, query]);

  async function handleQuickAction(
    rowId: string,
    host: string,
    action: RuleAction,
  ) {
    if (!host || savingKey) {
      return;
    }
    const key = `${rowId}::${action}`;
    setSavingKey(key);
    try {
      await onQuickAddRule(host, action);
      setSavedKey(key);
      window.setTimeout(() => {
        setSavedKey((curr) => (curr === key ? null : curr));
      }, 1600);
    } catch {
      // 顶层 App 已展示错误横幅，此处仅复位行内状态避免误显成功勾选
    } finally {
      setSavingKey(null);
    }
  }

  return (
    <section className="glass-card overflow-hidden rounded-2xl">
      {/* 顶栏：标题 + 活跃/最近分段开关 + 毛玻璃搜索框 */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--glass-divider)] px-5 py-3.5">
        <div className="flex flex-wrap items-center gap-3">
          <span className="meta-label">{t("activity.connectionsTitle")}</span>

          <div className="glass-well inline-flex rounded-xl p-0.5">
            <button
              type="button"
              onClick={() => setView("active")}
              className={`tactile inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                view === "active"
                  ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <span>{t("activity.tabActive")}</span>
              <span className="font-mono-num text-[10px] opacity-75">
                ({connections.length})
              </span>
            </button>
            <button
              type="button"
              onClick={() => setView("recent")}
              className={`tactile inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                view === "recent"
                  ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <span>{t("activity.tabRecent")}</span>
              <span className="font-mono-num text-[10px] opacity-75">
                ({recentConnections.length})
              </span>
            </button>
          </div>
        </div>

        <div className="relative flex w-full items-center sm:w-64">
          <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("activity.searchPlaceholder")}
            className="glass-input w-full rounded-xl py-1.5 pl-8 pr-7 text-[12px] placeholder:text-[var(--text-muted)]"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label={t("common.clear")}
              className="absolute right-2 rounded-full p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
          <Network className="h-5 w-5 text-[var(--text-muted)]" />
          <span className="text-[12px] font-medium text-[var(--text-muted)]">
            {query.trim()
              ? t("activity.noMatchConnections")
              : t("activity.emptyConnections")}
          </span>
        </div>
      ) : (
        <div>
          {/* 表头（桌面宽屏展示，置于滚动容器外部以彻底避免与首行及滚动内容重叠） */}
          <div className="hidden grid-cols-[minmax(0,2.2fr)_minmax(0,1.2fr)_minmax(0,1.5fr)_minmax(0,0.9fr)_auto] items-center gap-3 border-b border-[var(--glass-divider)] bg-[var(--glass-subtle)] px-5 py-2 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)] md:grid">
            <span>{t("activity.colHost")}</span>
            <span>{t("activity.colRule")}</span>
            <span>{t("activity.colChain")}</span>
            <span className="text-right">{t("activity.colTraffic")}</span>
            <span className="w-[126px] text-right">
              {t("activity.colQuickRule")}
            </span>
          </div>

          <div className="max-h-[360px] overflow-y-auto py-1">
            <div className="divide-y divide-[var(--glass-divider)]">
            {filtered.map((conn, idx) => {
              const rowId = conn.id || `${conn.host}-${conn.start}-${idx}`;
              const net = (conn.network || "tcp").toUpperCase();
              const chainLabel =
                conn.chain && conn.chain.length > 0
                  ? conn.chain.join(" → ")
                  : conn.outbound || "—";
              const isRowSaving = savingKey?.startsWith(`${rowId}::`) ?? false;
              const isRowSaved = savedKey?.startsWith(`${rowId}::`) ?? false;

              return (
                <div
                  key={rowId}
                  className="group grid grid-cols-1 items-center gap-2 px-5 py-2.5 text-[12px] transition-colors hover:bg-[var(--glass-subtle)] md:grid-cols-[minmax(0,2.2fr)_minmax(0,1.2fr)_minmax(0,1.5fr)_minmax(0,0.9fr)_auto] md:gap-3"
                >
                  {/* 目标域名 + 协议胶囊 + 进程名 */}
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span
                        className="truncate font-medium text-[var(--text-primary)]"
                        title={conn.host}
                      >
                        {conn.host || "—"}
                      </span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase leading-none ${
                          net === "UDP"
                            ? "bg-amber-500/14 text-amber-700 dark:text-amber-300"
                            : "bg-sky-500/14 text-sky-700 dark:text-sky-300"
                        }`}
                      >
                        {net}
                      </span>
                    </div>
                    {conn.process && (
                      <div
                        className="mt-0.5 truncate text-[11px] text-[var(--text-muted)]"
                        title={conn.process}
                      >
                        {conn.process}
                      </div>
                    )}
                  </div>

                  {/* 命中规则 */}
                  <div className="min-w-0">
                    <span
                      className="font-mono-num block truncate text-[11px] text-[var(--text-secondary)]"
                      title={conn.rule || "—"}
                    >
                      {conn.rule || "—"}
                    </span>
                  </div>

                  {/* 策略链 */}
                  <div className="min-w-0">
                    <span
                      className="block truncate text-[11px] font-medium text-[var(--text-primary)]"
                      title={chainLabel}
                    >
                      {chainLabel}
                    </span>
                  </div>

                  {/* 上下行流量 */}
                  <div className="font-mono-num flex items-center gap-2 text-[11px] text-[var(--text-secondary)] md:flex-col md:items-end md:gap-0.5">
                    <span>↑ {formatCompactBytes(conn.upload)}</span>
                    <span>↓ {formatCompactBytes(conn.download)}</span>
                  </div>

                  {/* 快建规则操作组（直连 / 代理 / 拒绝） */}
                  <div
                    className={`flex items-center justify-end gap-1 transition-opacity ${
                      isRowSaving || isRowSaved
                        ? "opacity-100"
                        : "opacity-80 group-hover:opacity-100 md:opacity-45"
                    }`}
                  >
                    {QUICK_ACTIONS.map((item) => {
                      const actionKey = `${rowId}::${item.action}`;
                      const isSaving = savingKey === actionKey;
                      const isSaved = savedKey === actionKey;
                      return (
                        <button
                          key={item.action}
                          type="button"
                          disabled={!conn.host || isRowSaving}
                          onClick={() =>
                            void handleQuickAction(
                              rowId,
                              conn.host,
                              item.action,
                            )
                          }
                          title={`${t(item.labelKey)}: ${conn.host}`}
                          className={`tactile glass-pill inline-flex h-6 items-center gap-0.5 rounded-full px-2 text-[10px] font-semibold text-[var(--text-secondary)] disabled:cursor-not-allowed disabled:opacity-40 ${
                            isSaved
                              ? "bg-emerald-500/18 text-emerald-700 dark:text-emerald-300"
                              : item.hoverClass
                          }`}
                        >
                          {isSaving ? (
                            <Loader2 className="h-2.5 w-2.5 animate-spin" />
                          ) : isSaved ? (
                            <Check className="h-2.5 w-2.5" />
                          ) : null}
                          <span>{t(item.labelKey)}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
            </div>
          </div>
        </div>
      )}
    </section>
  );
});
