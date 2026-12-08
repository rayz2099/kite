import { useCallback, useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  Globe,
  Pause,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
} from "lucide-react";
import type {
  CaptureFilter,
  CaptureListResult,
  CoreStatus,
  Entry,
  GroupCount,
  MITMStatus,
} from "../api/kite";
import {
  clearMITMCaptures,
  exportMITMCURL,
  exportMITMHAR,
  getMITMCaptureDetail,
  getMITMStatus,
  listMITMCaptures,
  setMITMEnabled,
  setMITMPaused,
} from "../api/kite";
import { CaptureInspector } from "../components/CaptureInspector";
import { GlassSwitch } from "../components/GlassSwitch";
import { MITMOnboardingModal } from "../components/MITMOnboardingModal";
import { MITMScopeModal } from "../components/MITMScopeModal";
import { useI18n } from "../i18n";

interface CapturePageProps {
  core: CoreStatus;
  allowLan: boolean;
  mixedPort: number;
  onEnableAllowLan: () => Promise<void>;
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
  allowLan,
  mixedPort,
  onEnableAllowLan,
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
  const [showScopes, setShowScopes] = useState(false);
  const [showOnboarding, setShowOnboarding] = useState(false);
  const [openSections, setOpenSections] = useState({
    processes: true,
    devices: true,
    domains: true,
  });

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
      await refreshCaptures();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExportHAR() {
    try {
      const harText = await exportMITMHAR({
        ...filter,
        search: searchInput.trim() || undefined,
      });
      const blob = new Blob([harText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `kite-capture-${Date.now()}.har`;
      a.click();
      URL.revokeObjectURL(url);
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
    <div className="flex h-full min-h-0 flex-col gap-3 px-6 pb-5 pt-2">
      {/* 顶部控制栏 */}
      <div className="glass-card flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <GlassSwitch
              checked={Boolean(status?.enabled)}
              disabled={busyToggle}
              label={t("capture.decrypt")}
              onChange={(next) => void handleToggleEnabled(next)}
            />
            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {t("capture.decrypt")}
            </span>
          </div>

          <button
            type="button"
            disabled={!core.running || busyToggle}
            onClick={() => void handleTogglePaused()}
            className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            {status?.paused ? (
              <Play className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Pause className="h-3.5 w-3.5" />
            )}
            <span>
              {status?.paused ? t("capture.resume") : t("capture.pause")}
            </span>
          </button>

          <button
            type="button"
            disabled={!core.running}
            onClick={() => void handleClear()}
            className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>{t("capture.clear")}</span>
          </button>

          <button
            type="button"
            disabled={!core.running}
            onClick={() => void handleExportHAR()}
            className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{t("capture.exportHar")}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowScopes(true)}
            className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-[12px] text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
          >
            <Filter className="h-3.5 w-3.5 text-sky-500" />
            <span>
              {t("capture.scopes")} ({status?.scopes.length ?? 0})
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShowOnboarding(true)}
            className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-[12px] text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
          >
            {status?.caTrusted ? (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
            )}
            <span>{t("capture.caMobile")}</span>
          </button>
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

      {/* 主三栏区域 */}
      <div className="glass-card grid min-h-0 flex-1 grid-cols-[200px_1.05fr_1fr] overflow-hidden rounded-2xl">
        {/* 左栏：进程 / 移动设备 IP / 域名分组树 */}
        <aside className="min-h-0 overflow-y-auto border-r border-[var(--glass-divider)] p-2.5 text-[12px]">
          <button
            type="button"
            onClick={clearTreeSelection}
            className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left font-medium ${
              !filter.process && !filter.clientIp && !filter.domain
                ? "glass-pill text-[var(--text-primary)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)]"
            }`}
          >
            <span>{t("capture.treeAll")}</span>
            <span className="font-mono text-[11px] text-[var(--text-muted)]">
              {list.total}
            </span>
          </button>

          <TreeGroup
            title={t("capture.treeProcesses")}
            icon={<Terminal className="h-3.5 w-3.5 text-sky-500" />}
            open={openSections.processes}
            onToggle={() =>
              setOpenSections((s) => ({ ...s, processes: !s.processes }))
            }
            items={list.groups.processes}
            activeName={filter.process}
            onSelect={(name) =>
              setFilter((prev) => ({
                limit: prev.limit,
                process: prev.process === name ? undefined : name,
              }))
            }
          />

          <TreeGroup
            title={t("capture.treeDevices")}
            icon={<Smartphone className="h-3.5 w-3.5 text-emerald-500" />}
            open={openSections.devices}
            onToggle={() =>
              setOpenSections((s) => ({ ...s, devices: !s.devices }))
            }
            items={list.groups.devices}
            activeName={filter.clientIp}
            onSelect={(name) =>
              setFilter((prev) => ({
                limit: prev.limit,
                clientIp: prev.clientIp === name ? undefined : name,
              }))
            }
          />

          <TreeGroup
            title={t("capture.treeDomains")}
            icon={<Globe className="h-3.5 w-3.5 text-violet-500" />}
            open={openSections.domains}
            onToggle={() =>
              setOpenSections((s) => ({ ...s, domains: !s.domains }))
            }
            items={list.groups.domains}
            activeName={filter.domain}
            onSelect={(name) =>
              setFilter((prev) => ({
                limit: prev.limit,
                domain: prev.domain === name ? undefined : name,
              }))
            }
          />
        </aside>

        {/* 中栏：紧凑抓包请求列表 */}
        <div className="min-h-0 overflow-y-auto border-r border-[var(--glass-divider)]">
          {list.items.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center p-6 text-center">
              <div className="text-[13px] font-medium text-[var(--text-secondary)]">
                {t("capture.emptyList")}
              </div>
              <p className="mt-1 max-w-xs text-[11.5px] text-[var(--text-muted)]">
                {t("capture.emptyHint")}
              </p>
            </div>
          ) : (
            <table className="w-full table-fixed border-collapse text-left text-[11.5px]">
              <thead className="sticky top-0 z-10 bg-[var(--glass-card)] text-[10.5px] text-[var(--text-muted)] backdrop-blur-md">
                <tr className="border-b border-[var(--glass-divider)]">
                  <th className="w-[62px] px-2.5 py-2 font-medium">
                    {t("capture.colTime")}
                  </th>
                  <th className="w-[46px] px-1.5 py-2 font-medium">
                    {t("capture.colStatus")}
                  </th>
                  <th className="w-[54px] px-1.5 py-2 font-medium">
                    {t("capture.colMethod")}
                  </th>
                  <th className="px-2 py-2 font-medium">
                    {t("capture.colUrl")}
                  </th>
                  <th className="w-[82px] px-1.5 py-2 font-medium">
                    {t("capture.colSource")}
                  </th>
                  <th className="w-[56px] px-1.5 py-2 text-right font-medium">
                    {t("capture.colSize")}
                  </th>
                  <th className="w-[56px] px-2.5 py-2 text-right font-medium">
                    {t("capture.colDuration")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--glass-divider)]">
                {list.items.map((item) => {
                  const selected = item.id === selectedId;
                  const source = item.processName || item.clientIp || "-";
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        selected
                          ? "bg-sky-500/14 text-[var(--text-primary)]"
                          : "hover:bg-[var(--glass-subtle)]"
                      }`}
                    >
                      <td className="px-2.5 py-1.5 font-mono text-[var(--text-muted)]">
                        {formatTimeShort(item.timestamp)}
                      </td>
                      <td
                        className={`px-1.5 py-1.5 font-mono font-semibold ${
                          item.status >= 400
                            ? "text-rose-500"
                            : item.status >= 300
                              ? "text-amber-500"
                              : "text-emerald-600 dark:text-emerald-400"
                        }`}
                      >
                        {item.status || "..."}
                      </td>
                      <td className="px-1.5 py-1.5 font-mono font-medium text-sky-600 dark:text-sky-300">
                        {item.method}
                      </td>
                      <td className="truncate px-2 py-1.5 font-mono text-[var(--text-primary)]">
                        {item.host}
                        {item.path}
                      </td>
                      <td className="truncate px-1.5 py-1.5 text-[var(--text-secondary)]">
                        {source}
                      </td>
                      <td className="px-1.5 py-1.5 text-right font-mono text-[var(--text-muted)]">
                        {formatCompactSize(
                          item.requestBodySize,
                          item.responseBodySize,
                        )}
                      </td>
                      <td className="px-2.5 py-1.5 text-right font-mono text-[var(--text-muted)]">
                        {item.durationMs}ms
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* 右栏：明文检查器 */}
        <div className="min-h-0">
          <CaptureInspector
            entry={selectedEntry}
            loading={loadingDetail}
            onCopyCurl={handleCopyCurl}
          />
        </div>
      </div>

      {showScopes && status && (
        <MITMScopeModal
          scopes={status.scopes}
          onUpdated={setStatus}
          onClose={() => setShowScopes(false)}
        />
      )}

      {showOnboarding && status && (
        <MITMOnboardingModal
          status={status}
          allowLan={allowLan}
          mixedPort={mixedPort}
          onEnableAllowLan={onEnableAllowLan}
          onUpdated={setStatus}
          onClose={() => setShowOnboarding(false)}
        />
      )}
    </div>
  );
}

function TreeGroup({
  title,
  icon,
  open,
  onToggle,
  items,
  activeName,
  onSelect,
}: {
  title: string;
  icon: React.ReactNode;
  open: boolean;
  onToggle: () => void;
  items: GroupCount[];
  activeName?: string;
  onSelect: (name: string) => void;
}) {
  return (
    <div className="mt-3">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-1.5 px-1.5 py-1 text-[11px] font-semibold text-[var(--text-muted)] hover:text-[var(--text-primary)]"
      >
        {open ? (
          <ChevronDown className="h-3 w-3" />
        ) : (
          <ChevronRight className="h-3 w-3" />
        )}
        {icon}
        <span>{title}</span>
      </button>
      {open && items.length > 0 && (
        <div className="mt-0.5 space-y-0.5 pl-2">
          {items.map((item) => (
            <button
              key={item.name}
              type="button"
              onClick={() => onSelect(item.name)}
              className={`flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1 text-left ${
                activeName === item.name
                  ? "glass-pill text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)]"
              }`}
            >
              <span className="truncate font-mono text-[11.5px]">
                {item.name}
              </span>
              <span className="shrink-0 font-mono text-[10.5px] text-[var(--text-muted)]">
                {item.count}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
