import { useCallback, useEffect, useState } from "react";
import {
  Check,
  CheckSquare,
  Download,
  ListChecks,
  PanelLeft,
  Pause,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
  X,
} from "lucide-react";
import type {
  CaptureFilter,
  CaptureListResult,
  CoreStatus,
  Entry,
  MITMStatus,
} from "../api/kite";
import {
  clearMITMCaptures,
  exportMITMCURL,
  getMITMCaptureDetail,
  getMITMStatus,
  listMITMCaptures,
  saveMITMHAR,
  setMITMEnabled,
  setMITMPaused,
} from "../api/kite";
import type { NavTab } from "../components/AppShell";
import { CaptureFilterSidebar } from "../components/CaptureFilterSidebar";
import { CaptureInspector } from "../components/CaptureInspector";
import { errorCategoryMeta } from "../components/captureDiag";
import { GlassSwitch } from "../components/GlassSwitch";
import { useI18n } from "../i18n";

interface CapturePageProps {
  core: CoreStatus;
  onNavigate: (tab: NavTab) => void;
  onError: (msg: string) => void;
}

const EMPTY_LIST: CaptureListResult = {
  total: 0,
  paused: false,
  groups: { processes: [], devices: [], domains: [] },
  items: [],
};

function formatTimeShort(tsMs: number): string {
  if (!tsMs) {
    return "-";
  }
  const d = new Date(tsMs);
  return d.toTimeString().slice(0, 8);
}

function formatCompactSize(reqBytes: number, respBytes: number): string {
  const total = Math.max(0, reqBytes) + Math.max(0, respBytes);
  if (total < 1024) {
    return `${total}B`;
  }
  if (total < 1024 * 1024) {
    return `${(total / 1024).toFixed(1)}K`;
  }
  return `${(total / (1024 * 1024)).toFixed(1)}M`;
}

/** Proxyman 风格三栏抓包工作台：左侧进程/设备/域名筛选树、中间实时请求列表与右侧明文检查器。 */
export function CapturePage({
  core,
  onNavigate,
  onError,
}: CapturePageProps) {
  const { t } = useI18n();
  const [status, setStatus] = useState<MITMStatus | null>(null);
  const [list, setList] = useState<CaptureListResult>(EMPTY_LIST);
  const [filter, setFilter] = useState<CaptureFilter>({ limit: 300 });
  const [searchInput, setSearchInput] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<Entry | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [busyToggle, setBusyToggle] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [exportSaved, setExportSaved] = useState(false);
  const [selectMode, setSelectMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  const activeChip = filter.process || filter.domain || filter.clientIp;
  const allVisibleSelected =
    list.items.length > 0 &&
    list.items.every((item) => selectedIds.has(item.id));
  const rowGridCols = selectMode
    ? "grid-cols-[30px_48px_54px_minmax(0,1fr)_110px_54px_58px_68px]"
    : "grid-cols-[48px_54px_minmax(0,1fr)_110px_54px_58px_68px]";

  const refreshStatus = useCallback(async () => {
    try {
      const next = await getMITMStatus();
      setStatus(next);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }, [onError]);

  const refreshCaptures = useCallback(async () => {
    if (!core.running) {
      return;
    }
    try {
      const res = await listMITMCaptures({
        ...filter,
        search: searchInput.trim() || undefined,
      });
      setList(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }, [core.running, filter, searchInput, onError]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus, core.running]);

  useEffect(() => {
    void refreshCaptures();
    if (!core.running || status?.paused) {
      return;
    }
    const timer = setInterval(() => {
      void refreshCaptures();
    }, 1200);
    return () => clearInterval(timer);
  }, [core.running, status?.paused, refreshCaptures]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedEntry(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    void getMITMCaptureDetail(selectedId)
      .then((entry) => {
        if (active) {
          setSelectedEntry(entry);
        }
      })
      .catch((err) => {
        if (active) {
          onError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (active) {
          setLoadingDetail(false);
        }
      });
    return () => {
      active = false;
    };
  }, [selectedId, onError]);

  async function handleToggleEnabled(nextVal: boolean) {
    setBusyToggle(true);
    try {
      const updated = await setMITMEnabled(nextVal);
      setStatus(updated);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyToggle(false);
    }
  }

  async function handleTogglePaused() {
    if (!status) {
      return;
    }
    setBusyToggle(true);
    try {
      const updated = await setMITMPaused(!status.paused);
      setStatus(updated);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyToggle(false);
    }
  }

  async function handleClear() {
    try {
      await clearMITMCaptures();
      setSelectedId(null);
      setSelectedEntry(null);
      setSelectedIds(new Set());
      setSelectMode(false);
      await refreshCaptures();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  function handleToggleSelectMode() {
    setSelectMode((prev) => {
      if (prev) {
        setSelectedIds(new Set());
      }
      return !prev;
    });
  }

  function handleToggleRowSelection(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }

  function handleToggleSelectAll() {
    if (allVisibleSelected) {
      setSelectedIds(new Set());
      return;
    }
    setSelectedIds(new Set(list.items.map((item) => item.id)));
  }

  async function handleExportHAR() {
    if (selectMode && selectedIds.size === 0) {
      return;
    }
    try {
      const savedPath = await saveMITMHAR(
        selectMode
          ? { ids: Array.from(selectedIds) }
          : {
              ...filter,
              search: searchInput.trim() || undefined,
            },
      );
      if (!savedPath) {
        return;
      }
      setExportSaved(true);
      setTimeout(() => setExportSaved(false), 1800);
      if (selectMode) {
        setSelectMode(false);
        setSelectedIds(new Set());
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleCopyCurl(id: string) {
    try {
      const cmd = await exportMITMCURL(id);
      await navigator.clipboard.writeText(cmd);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  function clearTreeSelection() {
    setFilter({ limit: 300 });
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5">
      {/* 顶部控制栏 */}
      <div className="glass-card flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-2xl px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            title={t("capture.treeProcesses")}
            aria-label={t("capture.treeProcesses")}
            aria-pressed={sidebarOpen}
            onClick={() => setSidebarOpen((v) => !v)}
            className={`glass-pill inline-flex h-7 w-7 items-center justify-center rounded-xl transition-colors ${
              sidebarOpen || activeChip
                ? "text-sky-500"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <PanelLeft className="h-3.5 w-3.5" />
          </button>

          <div className="flex items-center gap-1.5">
            <GlassSwitch
              checked={Boolean(status?.enabled)}
              disabled={busyToggle}
              label={t("capture.decrypt")}
              onChange={(next) => void handleToggleEnabled(next)}
            />
            <span className="text-[12px] font-medium text-[var(--text-primary)]">
              {t("capture.decrypt")}
            </span>
          </div>

          <button
            type="button"
            disabled={!core.running || busyToggle}
            title={status?.paused ? t("capture.resume") : t("capture.pause")}
            aria-label={status?.paused ? t("capture.resume") : t("capture.pause")}
            onClick={() => void handleTogglePaused()}
            className="glass-pill inline-flex h-7 w-7 items-center justify-center rounded-xl text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            {status?.paused ? (
              <Play className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Pause className="h-3.5 w-3.5" />
            )}
          </button>

          <button
            type="button"
            disabled={!core.running}
            title={t("capture.clear")}
            aria-label={t("capture.clear")}
            onClick={() => void handleClear()}
            className="glass-pill inline-flex h-7 w-7 items-center justify-center rounded-xl text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            disabled={!core.running || (selectMode && selectedIds.size === 0)}
            title={
              exportSaved
                ? t("capture.exportSaved")
                : selectMode
                  ? t("capture.exportSelectedHar")
                  : t("capture.exportHar")
            }
            aria-label={
              selectMode ? t("capture.exportSelectedHar") : t("capture.exportHar")
            }
            onClick={() => void handleExportHAR()}
            className={`glass-pill inline-flex h-7 items-center justify-center gap-1 rounded-xl text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45 ${
              selectMode && selectedIds.size > 0 ? "px-2" : "w-7"
            }`}
          >
            {exportSaved ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            {selectMode && selectedIds.size > 0 && (
              <span className="font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-300">
                {selectedIds.size}
              </span>
            )}
          </button>

          <button
            type="button"
            disabled={!core.running || list.items.length === 0}
            title={t("capture.selectMode")}
            aria-label={t("capture.selectMode")}
            aria-pressed={selectMode}
            onClick={handleToggleSelectMode}
            className={`glass-pill inline-flex h-7 w-7 items-center justify-center rounded-xl transition-colors disabled:opacity-45 ${
              selectMode
                ? "text-sky-500"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <ListChecks className="h-3.5 w-3.5" />
          </button>

          {selectMode && (
            <button
              type="button"
              disabled={list.items.length === 0}
              onClick={handleToggleSelectAll}
              className="glass-pill inline-flex h-7 items-center gap-1.5 rounded-xl px-2 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)] disabled:opacity-45"
            >
              <span>
                {allVisibleSelected
                  ? t("capture.deselectAll")
                  : t("capture.selectAll")}
              </span>
              <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                {selectedIds.size}/{list.items.length}
              </span>
            </button>
          )}

          <button
            type="button"
            title={t("capture.configureDecrypt")}
            onClick={() => onNavigate("decrypt")}
            className="glass-pill inline-flex h-7 items-center gap-1 rounded-xl px-2 text-[11.5px] text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
          >
            {status?.caTrusted ? (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
            )}
            <span className="font-mono text-[11px]">
              {(status?.scopes.length ?? 0) + (status?.derivedScopes?.length ?? 0)}
            </span>
          </button>

          {activeChip && (
            <button
              type="button"
              title={activeChip}
              onClick={clearTreeSelection}
              className="inline-flex h-7 max-w-[160px] items-center gap-1 rounded-xl bg-sky-500/15 px-2 font-mono text-[11px] text-sky-600 hover:bg-sky-500/25 dark:text-sky-300"
            >
              <span className="truncate">{activeChip}</span>
              <X className="h-3 w-3 shrink-0" />
            </button>
          )}
        </div>

        <div className="relative min-w-[210px]">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder={t("capture.searchPlaceholder")}
            className="w-full rounded-xl border border-[var(--glass-border)] bg-[var(--glass-input)] py-1.5 pl-8 pr-3 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
          />
        </div>
      </div>

      {!core.running && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-[12px] text-amber-700 dark:text-amber-300">
          {t("capture.coreOffline")}
        </div>
      )}

      {/* Proxyman 风格工作台：可折叠左侧栏（下拉切换进程/域名/IP） + 右上列表 + 右下明文详情抽屉 */}
      <div className="glass-card flex min-h-0 flex-1 overflow-hidden rounded-2xl">
        {sidebarOpen && (
          <CaptureFilterSidebar
            total={list.total}
            groups={list.groups}
            filter={filter}
            onSelectFilter={setFilter}
          />
        )}

        {/* 右侧主区：固定表头 + 独立垂直滚动列表 + 底部明文检查器 */}
        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {list.items.length === 0 ? (
            <div className="flex min-h-0 flex-1 flex-col items-center justify-center p-6 text-center">
              <div className="text-[13px] font-medium text-[var(--text-secondary)]">
                {t("capture.emptyList")}
              </div>
              <p className="mt-1 max-w-xs text-[11.5px] text-[var(--text-muted)]">
                {t("capture.emptyHint")}
              </p>
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              {/* 固定表头：不参与滚动，避免垂直滚动条贯穿表头或被毛玻璃圆角裁切 */}
              <div
                className={`grid shrink-0 items-center border-b border-[var(--glass-divider)] bg-[var(--glass-card)] pr-[10px] text-[10.5px] font-medium text-[var(--text-muted)] ${rowGridCols}`}
              >
                {selectMode && (
                  <button
                    type="button"
                    onClick={handleToggleSelectAll}
                    title={
                      allVisibleSelected
                        ? t("capture.deselectAll")
                        : t("capture.selectAll")
                    }
                    aria-label={
                      allVisibleSelected
                        ? t("capture.deselectAll")
                        : t("capture.selectAll")
                    }
                    className="flex items-center justify-center py-2 pl-2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    {allVisibleSelected ? (
                      <CheckSquare className="h-3.5 w-3.5 text-sky-500" />
                    ) : (
                      <Square className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
                <div className="truncate px-2.5 py-2">{t("capture.colStatus")}</div>
                <div className="truncate px-1.5 py-2">{t("capture.colMethod")}</div>
                <div className="truncate px-2 py-2">{t("capture.colUrl")}</div>
                <div className="truncate px-1.5 py-2">{t("capture.colSource")}</div>
                <div className="truncate px-1.5 py-2 text-right">{t("capture.colSize")}</div>
                <div className="truncate px-1.5 py-2 text-right">{t("capture.colDuration")}</div>
                <div className="truncate px-2.5 py-2 text-right">{t("capture.colTime")}</div>
              </div>

              {/* 独立垂直滚动数据区 */}
              <div className="min-h-0 flex-1 divide-y divide-[var(--glass-divider)] overflow-x-hidden overflow-y-scroll text-[11.5px]">
                {list.items.map((item) => {
                  const selected = item.id === selectedId;
                  const checked = selectedIds.has(item.id);
                  const source = item.processName || item.clientIp || "-";
                  return (
                    <div
                      key={item.id}
                      onClick={() =>
                        selectMode
                          ? handleToggleRowSelection(item.id)
                          : setSelectedId(item.id)
                      }
                      className={`grid cursor-pointer items-center transition-colors ${rowGridCols} ${
                        selectMode && checked
                          ? "bg-sky-500/12 text-[var(--text-primary)]"
                          : !selectMode && selected
                            ? "bg-sky-500/14 text-[var(--text-primary)]"
                            : "hover:bg-[var(--glass-subtle)]"
                      }`}
                    >
                      {selectMode && (
                        <div className="flex items-center justify-center py-1.5 pl-2">
                          {checked ? (
                            <CheckSquare className="h-3.5 w-3.5 text-sky-500" />
                          ) : (
                            <Square className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                          )}
                        </div>
                      )}
                      <div
                        className={`truncate whitespace-nowrap px-2.5 py-1.5 font-mono font-semibold ${
                          item.kind === "tls_error"
                            ? "text-rose-500"
                            : item.kind === "bypass"
                              ? "text-amber-500"
                              : item.status >= 400
                                ? "text-rose-500"
                                : item.status >= 300
                                  ? "text-amber-500"
                                  : "text-emerald-600 dark:text-emerald-400"
                        }`}
                      >
                        {item.kind === "tls_error"
                          ? "ERR"
                          : item.kind === "bypass"
                            ? "BYP"
                            : item.status || "..."}
                      </div>
                      <div className="truncate whitespace-nowrap px-1.5 py-1.5 font-mono font-medium text-sky-600 dark:text-sky-300">
                        {item.kind === "tls_error" || item.kind === "bypass"
                          ? "TLS"
                          : item.method}
                      </div>
                      <div
                        title={`${item.host}${item.path}${item.warning ? `\n${item.warning}` : ""}`}
                        className="flex min-w-0 items-center gap-1.5 px-2 py-1.5 font-mono text-[var(--text-primary)]"
                      >
                        {item.kind === "websocket" && (
                          <span className="inline-flex shrink-0 items-center gap-1 rounded bg-violet-500/15 px-1 py-0.5 text-[9.5px] font-semibold text-violet-600 dark:text-violet-300">
                            {item.wsState === "open" && (
                              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-500" />
                            )}
                            WS
                          </span>
                        )}
                        {item.kind !== "websocket" &&
                          !item.complete &&
                          item.alpn === "h2" && (
                            <span className="inline-flex shrink-0 items-center gap-1 rounded bg-sky-500/15 px-1 py-0.5 text-[9.5px] font-semibold text-sky-600 dark:text-sky-300">
                              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-sky-500" />
                              H2
                            </span>
                          )}
                        {(item.kind === "tls_error" || item.kind === "bypass") &&
                          (() => {
                            const meta = errorCategoryMeta(item.errorCategory);
                            if (!meta) return null;
                            return (
                              <span
                                className={`shrink-0 rounded px-1 py-0.5 font-sans text-[9.5px] font-semibold ${meta.className}`}
                              >
                                {t(meta.titleKey)}
                              </span>
                            );
                          })()}
                        <span className="min-w-0 truncate">
                          {item.host}
                          {item.path}
                        </span>
                      </div>
                      <div
                        title={source}
                        className="truncate px-1.5 py-1.5 text-[var(--text-secondary)]"
                      >
                        {source}
                      </div>
                      <div className="whitespace-nowrap px-1.5 py-1.5 text-right font-mono text-[var(--text-muted)]">
                        {formatCompactSize(
                          item.requestBodySize,
                          item.responseBodySize,
                        )}
                      </div>
                      <div className="whitespace-nowrap px-1.5 py-1.5 text-right font-mono text-[var(--text-muted)]">
                        {item.durationMs}ms
                      </div>
                      <div className="whitespace-nowrap px-2.5 py-1.5 text-right font-mono text-[var(--text-muted)]">
                        {formatTimeShort(item.timestamp)}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {selectedId && (
            <div className="h-[48%] min-h-[220px] shrink-0 border-t border-[var(--glass-divider)]">
              <CaptureInspector
                entry={selectedEntry}
                loading={loadingDetail}
                onCopyCurl={handleCopyCurl}
                onClose={() => setSelectedId(null)}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
