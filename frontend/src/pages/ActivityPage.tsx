import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  AppWindow,
  GitFork,
  Globe,
  RefreshCw,
} from "lucide-react";
import {
  getActivity,
  type ActivitySnapshot,
  type ConnectionSummary,
  type CoreStatus,
  type OutboundMode,
  type PolicyGroup,
  type RuleAction,
  type SubscriptionItem,
  type TrafficBucket,
} from "../api/kite";
import { ConnectionsInspector } from "../components/ConnectionsInspector";
import { useI18n, type MessageKey } from "../i18n";

const HISTORY_LEN = 30;
const POLL_INTERVAL_MS = 1000;
const EMPTY_CONNECTIONS: ConnectionSummary[] = [];

type BreakdownTab = "client" | "domain" | "policy";

interface ActivityPageProps {
  core: CoreStatus;
  mixedPort: number;
  allowLan: boolean;
  activeSub: SubscriptionItem | undefined;
  groups: PolicyGroup[];
  latencies: Record<string, number>;
  busyAction: string | null;
  testingGroups: Record<string, boolean>;
  testingOutbounds: Record<string, boolean>;
  onSetMode: (mode: OutboundMode) => void;
  onTestGroup: (groupTag: string) => void;
  onTestOutbound: (outbound: string) => void;
  onQuickAddRule: (host: string, action: RuleAction) => Promise<void>;
}

const INITIAL_ACTIVITY: ActivitySnapshot = {
  running: false,
  uploadRate: 0,
  downloadRate: 0,
  totalUpload: 0,
  totalDownload: 0,
  directBytes: 0,
  proxyBytes: 0,
  activeConnections: 0,
  connections: [],
  recentConnections: [],
  byClient: [],
  byDomain: [],
  byPolicy: [],
};

const OUTBOUND_MODES: Array<{ value: OutboundMode; labelKey: MessageKey }> = [
  { value: "rule", labelKey: "mode.rule" },
  { value: "global", labelKey: "mode.global" },
  { value: "direct", labelKey: "mode.direct" },
];

const BREAKDOWN_TABS: Array<{ id: BreakdownTab; labelKey: MessageKey }> = [
  { id: "client", labelKey: "activity.tabClient" },
  { id: "domain", labelKey: "activity.tabDomain" },
  { id: "policy", labelKey: "activity.tabPolicy" },
];

/** 将字节数拆分为数值与单位，便于大号等宽数字与单位分离排版。 */
function formatByteParts(bytes: number, perSec = false): {
  value: string;
  unit: string;
} {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const units = perSec
    ? ["B/s", "KB/s", "MB/s", "GB/s"]
    : ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = safe;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const formatted =
    idx === 0
      ? Math.round(val).toString()
      : val >= 100
        ? val.toFixed(0)
        : val >= 10
          ? val.toFixed(1)
          : val.toFixed(2);
  return { value: formatted, unit: units[idx] };
}

/** 格式化为紧凑单行字节字符串（如 543.2 MB 或 201 KB/s）。 */
function formatBytesInline(bytes: number, perSec = false): string {
  const parts = formatByteParts(bytes, perSec);
  return `${parts.value} ${parts.unit}`;
}

/** 平滑 SVG 面积折线图：用于实时上传/下载速率走势，保持 30 点定长缓冲无抖动。 */
function Sparkline({
  points,
  stroke,
  fillTop,
  fillBottom,
}: {
  points: number[];
  stroke: string;
  fillTop: string;
  fillBottom: string;
}) {
  const gradId = useId();
  const width = 180;
  const height = 52;
  const padTop = 6;
  const padBottom = 4;
  const usableHeight = height - padTop - padBottom;

  const { linePath, areaPath } = useMemo(() => {
    const count = points.length;
    if (count < 2) {
      const y = height - padBottom;
      return {
        linePath: `M 0 ${y} L ${width} ${y}`,
        areaPath: `M 0 ${height} L 0 ${y} L ${width} ${y} L ${width} ${height} Z`,
      };
    }

    const maxVal = Math.max(...points, 1);
    const stepX = width / (count - 1);
    const coords = points.map((v, i) => ({
      x: i * stepX,
      y: height - padBottom - (Math.max(0, v) / maxVal) * usableHeight,
    }));

    // 使用中点二次贝塞尔插值，曲线流畅且不产生过冲负值
    let d = `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
    for (let i = 1; i < coords.length - 1; i += 1) {
      const midX = (coords[i].x + coords[i + 1].x) / 2;
      const midY = (coords[i].y + coords[i + 1].y) / 2;
      d += ` Q ${coords[i].x.toFixed(2)} ${coords[i].y.toFixed(2)} ${midX.toFixed(2)} ${midY.toFixed(2)}`;
    }
    const last = coords[coords.length - 1];
    d += ` L ${last.x.toFixed(2)} ${last.y.toFixed(2)}`;

    const area = `${d} L ${width} ${height} L 0 ${height} Z`;
    return { linePath: d, areaPath: area };
  }, [points, usableHeight]);

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      className="h-12 w-full overflow-visible"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={fillTop} stopOpacity="0.32" />
          <stop offset="100%" stopColor={fillBottom} stopOpacity="0.01" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path
        d={linePath}
        fill="none"
        stroke={stroke}
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** 活动页：复刻 Surge macOS Activity 便当布局，提供实时速率折线、延迟探针与流量排行。 */
export function ActivityPage({
  core,
  mixedPort,
  allowLan,
  activeSub,
  groups,
  latencies,
  busyAction,
  testingGroups,
  testingOutbounds,
  onSetMode,
  onTestGroup,
  onTestOutbound,
  onQuickAddRule,
}: ActivityPageProps) {
  const { t } = useI18n();
  const [snapshot, setSnapshot] = useState<ActivitySnapshot>(INITIAL_ACTIVITY);
  const [uploadHistory, setUploadHistory] = useState<number[]>(() =>
    Array(HISTORY_LEN).fill(0),
  );
  const [downloadHistory, setDownloadHistory] = useState<number[]>(() =>
    Array(HISTORY_LEN).fill(0),
  );
  const [peakUpload, setPeakUpload] = useState(0);
  const [peakDownload, setPeakDownload] = useState(0);
  const [breakdownTab, setBreakdownTab] = useState<BreakdownTab>("client");
  const inFlightRef = useRef(false);

  // 仅在 Activity 页挂载时每秒轮询实时流量快照，卸载后自动停止避免后台开销
  useEffect(() => {
    let cancelled = false;

    async function poll() {
      if (inFlightRef.current) {
        return;
      }
      inFlightRef.current = true;
      try {
        const next = await getActivity();
        if (cancelled) {
          return;
        }
        setSnapshot(next);
        const up = next.running ? Math.max(0, next.uploadRate) : 0;
        const down = next.running ? Math.max(0, next.downloadRate) : 0;
        setUploadHistory((prev) => [...prev.slice(1), up]);
        setDownloadHistory((prev) => [...prev.slice(1), down]);
        setPeakUpload((prev) => Math.max(prev, up));
        setPeakDownload((prev) => Math.max(prev, down));
      } catch {
        // 轮询瞬态失败时保持上一帧视图，避免频繁弹出全局报错打断观察
      } finally {
        inFlightRef.current = false;
      }
    }

    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  const activeModeMeta =
    OUTBOUND_MODES.find((m) => m.value === core.mode) ?? OUTBOUND_MODES[0];
  const profileName =
    activeSub?.name || core.activeProfileName || t("common.none");

  // 选取首个非直连/拦截策略组作为主代理组，用于展示当前延迟与一键重测
  const primaryGroup = useMemo(() => {
    const selector = groups.find(
      (g) => g.type.toLowerCase() === "selector" && g.now,
    );
    return selector ?? groups[0];
  }, [groups]);

  const activeOutbound = primaryGroup?.now || "";
  const heroLatency = useMemo(() => {
    if (!core.running || !activeOutbound) {
      return undefined;
    }
    const ms =
      latencies[activeOutbound] ?? primaryGroup?.latencies?.[activeOutbound];
    return typeof ms === "number" && ms > 0 ? ms : undefined;
  }, [core.running, activeOutbound, latencies, primaryGroup]);

  const isProbing =
    (primaryGroup ? Boolean(testingGroups[primaryGroup.tag]) : false) ||
    (activeOutbound ? Boolean(testingOutbounds[activeOutbound]) : false);

  function cycleOutboundMode() {
    const idx = OUTBOUND_MODES.findIndex((m) => m.value === core.mode);
    const next = OUTBOUND_MODES[(idx + 1) % OUTBOUND_MODES.length];
    onSetMode(next.value);
  }

  function handleReprobe() {
    if (!core.running || isProbing) {
      return;
    }
    if (primaryGroup) {
      onTestGroup(primaryGroup.tag);
      return;
    }
    if (activeOutbound) {
      onTestOutbound(activeOutbound);
    }
  }

  const uploadParts = formatByteParts(
    snapshot.running ? snapshot.uploadRate : 0,
    true,
  );
  const downloadParts = formatByteParts(
    snapshot.running ? snapshot.downloadRate : 0,
    true,
  );

  // 统计活跃连接涉及的唯一进程数与唯一域名数
  const { processCount, domainCount } = useMemo(() => {
    const procs = new Set<string>();
    const hosts = new Set<string>();
    for (const c of snapshot.connections ?? []) {
      if (c.process) {
        procs.add(c.process);
      }
      if (c.host) {
        hosts.add(c.host);
      }
    }
    return {
      processCount: Math.max(procs.size, snapshot.byClient?.length ?? 0),
      domainCount: Math.max(hosts.size, snapshot.byDomain?.length ?? 0),
    };
  }, [snapshot.connections, snapshot.byClient, snapshot.byDomain]);

  const directBytes = Math.max(0, snapshot.directBytes);
  const proxyBytes = Math.max(0, snapshot.proxyBytes);
  const splitTotal = directBytes + proxyBytes;
  const totalBytes = Math.max(
    snapshot.totalUpload + snapshot.totalDownload,
    splitTotal,
  );
  const totalParts = formatByteParts(totalBytes);
  const directPct = splitTotal > 0 ? (directBytes / splitTotal) * 100 : 0;
  const proxyPct = splitTotal > 0 ? (proxyBytes / splitTotal) * 100 : 0;

  const breakdownEntries: TrafficBucket[] = useMemo(() => {
    const list =
      breakdownTab === "client"
        ? snapshot.byClient
        : breakdownTab === "domain"
          ? snapshot.byDomain
          : snapshot.byPolicy;
    return (list ?? []).slice(0, 7);
  }, [breakdownTab, snapshot.byClient, snapshot.byDomain, snapshot.byPolicy]);

  const maxBucketTotal = useMemo(
    () =>
      breakdownEntries.reduce((acc, item) => Math.max(acc, item.total), 0) || 1,
    [breakdownEntries],
  );

  const BucketIcon =
    breakdownTab === "client"
      ? AppWindow
      : breakdownTab === "domain"
        ? Globe
        : GitFork;

  return (
    <div className="space-y-5">
      {/* 页面标题 */}
      <header className="flex items-center justify-between gap-4">
        <h1 className="page-title">{t("activity.title")}</h1>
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
          <div className="font-mono-num mt-0.5 truncate text-[14px] font-semibold text-[var(--text-primary)]">
            {allowLan ? "0.0.0.0" : "127.0.0.1"}:{mixedPort}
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

      {/* Row 1: 3 列非对称便当网格（延迟宽卡 + 上传折线卡 + 下载折线卡） */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* 延迟卡片（宽） */}
        <section className="glass-card flex flex-col justify-between rounded-2xl p-5 lg:col-span-6">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="meta-label">{t("activity.latency")}</span>
              <button
                type="button"
                disabled={!core.running || !primaryGroup || isProbing}
                onClick={handleReprobe}
                title={t("activity.reprobe")}
                aria-label={t("activity.reprobe")}
                className="tactile inline-flex h-5 w-5 items-center justify-center rounded-full text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
              >
                <RefreshCw
                  className={`h-3 w-3 ${isProbing ? "animate-spin" : ""}`}
                />
              </button>
            </div>
            {primaryGroup && (
              <span
                className="glass-pill max-w-[160px] truncate rounded-full px-2.5 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]"
                title={primaryGroup.tag}
              >
                {primaryGroup.tag}
              </span>
            )}
          </div>

          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="tabular-nums text-[32px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
              {heroLatency !== undefined ? heroLatency : "--"}
            </span>
            {heroLatency !== undefined && (
              <span className="text-[13px] font-semibold text-[var(--text-secondary)]">
                ms
              </span>
            )}
          </div>

          <div className="mt-5 grid grid-cols-3 gap-3 border-t border-[var(--glass-divider)] pt-3">
            <div className="min-w-0">
              <div className="meta-label truncate">
                {t("activity.activeGroup")}
              </div>
              <div
                className="mt-1 truncate text-[13px] font-semibold text-[var(--text-primary)]"
                title={activeOutbound || t("common.none")}
              >
                {activeOutbound || t("common.none")}
              </div>
            </div>

            <div className="min-w-0 border-l border-[var(--glass-divider)] pl-3">
              <div className="meta-label truncate">{t("activity.mode")}</div>
              <div className="mt-1 truncate text-[13px] font-semibold text-[var(--text-primary)]">
                {t(activeModeMeta.labelKey)}
              </div>
            </div>

            <div className="min-w-0 border-l border-[var(--glass-divider)] pl-3">
              <div className="meta-label truncate">{t("activity.tun")}</div>
              <div className="mt-1 flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                    core.tunEnabled
                      ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.6)]"
                      : "bg-zinc-400/60 dark:bg-zinc-500/60"
                  }`}
                />
                <span className="truncate">
                  {core.tunEnabled ? t("status.on") : t("status.off")}
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* 上传实时速率卡片（紫罗兰折线） */}
        <section className="glass-card flex flex-col justify-between overflow-hidden rounded-2xl pt-4 lg:col-span-3">
          <div className="px-4">
            <div className="flex items-center justify-between gap-2">
              <span className="meta-label">{t("activity.upload")}</span>
              <span
                className="font-mono-num text-[10px] text-[var(--text-muted)]"
                title={t("activity.peak")}
              >
                {formatBytesInline(peakUpload, true)}
              </span>
            </div>

            <div className="mt-1.5 flex items-baseline gap-1">
              <span className="tabular-nums text-[26px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
                {uploadParts.value}
              </span>
              <span className="text-[12px] font-semibold text-[var(--text-secondary)]">
                {uploadParts.unit}
              </span>
            </div>

            <div className="mt-2 flex items-center justify-between text-[10px] text-[var(--text-muted)]">
              <span>{t("activity.total")}</span>
              <span className="font-mono-num">
                {formatBytesInline(snapshot.totalUpload)}
              </span>
            </div>
          </div>

          <div className="mt-2">
            <Sparkline
              points={uploadHistory}
              stroke="#7c3aed"
              fillTop="#8b5cf6"
              fillBottom="#8b5cf6"
            />
          </div>
        </section>

        {/* 下载实时速率卡片（天青蓝折线） */}
        <section className="glass-card flex flex-col justify-between overflow-hidden rounded-2xl pt-4 lg:col-span-3">
          <div className="px-4">
            <div className="flex items-center justify-between gap-2">
              <span className="meta-label">{t("activity.download")}</span>
              <span
                className="font-mono-num text-[10px] text-[var(--text-muted)]"
                title={t("activity.peak")}
              >
                {formatBytesInline(peakDownload, true)}
              </span>
            </div>

            <div className="mt-1.5 flex items-baseline gap-1">
              <span className="tabular-nums text-[26px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
                {downloadParts.value}
              </span>
              <span className="text-[12px] font-semibold text-[var(--text-secondary)]">
                {downloadParts.unit}
              </span>
            </div>

            <div className="mt-2 flex items-center justify-between text-[10px] text-[var(--text-muted)]">
              <span>{t("activity.total")}</span>
              <span className="font-mono-num">
                {formatBytesInline(snapshot.totalDownload)}
              </span>
            </div>
          </div>

          <div className="mt-2">
            <Sparkline
              points={downloadHistory}
              stroke="#0ea5e9"
              fillTop="#38bdf8"
              fillBottom="#38bdf8"
            />
          </div>
        </section>
      </div>

      {/* Row 2: 2 列便当网格（左列堆叠活跃连接与总流量，右列流量维度排行） */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="flex flex-col gap-4 lg:col-span-5">
          {/* 活跃连接卡片 */}
          <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
            <div className="flex items-center justify-between">
              <span className="meta-label">
                {t("activity.activeConnections")}
              </span>
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  snapshot.running
                    ? "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.6)]"
                    : "bg-zinc-400/50 dark:bg-zinc-500/50"
                }`}
              />
            </div>

            <div className="mt-2 tabular-nums text-[32px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
              {snapshot.activeConnections}
            </div>

            <div className="mt-5 grid grid-cols-2 gap-3 border-t border-[var(--glass-divider)] pt-3">
              <div>
                <div className="tabular-nums text-[18px] font-bold leading-none text-[var(--text-primary)]">
                  {processCount}
                </div>
                <div className="mt-1 text-[11px] font-medium text-[var(--text-muted)]">
                  {t("activity.processes")}
                </div>
              </div>
              <div className="border-l border-[var(--glass-divider)] pl-3">
                <div className="tabular-nums text-[18px] font-bold leading-none text-[var(--text-primary)]">
                  {domainCount}
                </div>
                <div className="mt-1 text-[11px] font-medium text-[var(--text-muted)]">
                  {t("activity.domains")}
                </div>
              </div>
            </div>
          </section>

          {/* 总流量与直连/代理双色进度条卡片 */}
          <section className="glass-card flex flex-col justify-between rounded-2xl p-5">
            <div className="flex items-center justify-between">
              <span className="meta-label">{t("activity.totalTraffic")}</span>
            </div>

            <div className="mt-2 flex items-baseline gap-1.5">
              <span className="tabular-nums text-[28px] font-bold leading-none tracking-tight text-[var(--text-primary)]">
                {totalParts.value}
              </span>
              <span className="text-[13px] font-semibold text-[var(--text-secondary)]">
                {totalParts.unit}
              </span>
            </div>

            <div className="mt-4 flex items-end justify-between gap-2">
              <div>
                <div className="meta-label">{t("activity.direct")}</div>
                <div className="font-mono-num mt-0.5 text-[13px] font-semibold text-[var(--text-primary)]">
                  {formatBytesInline(directBytes)}
                </div>
              </div>
              <div className="text-right">
                <div className="meta-label">{t("activity.proxy")}</div>
                <div className="font-mono-num mt-0.5 text-[13px] font-semibold text-[var(--text-primary)]">
                  {formatBytesInline(proxyBytes)}
                </div>
              </div>
            </div>

            {/* Surge 风格靛蓝 + 天青双色分流条 */}
            <div className="mt-2.5 flex h-2.5 w-full gap-1 overflow-hidden rounded-full bg-[var(--glass-subtle)]">
              {splitTotal > 0 ? (
                <>
                  {directPct > 0 && (
                    <div
                      className="h-full rounded-l-full bg-indigo-500 transition-[width] duration-300"
                      style={{ width: `${Math.max(directPct, 2)}%` }}
                    />
                  )}
                  {proxyPct > 0 && (
                    <div
                      className="h-full rounded-r-full bg-sky-400 transition-[width] duration-300"
                      style={{ width: `${Math.max(proxyPct, 2)}%` }}
                    />
                  )}
                </>
              ) : null}
            </div>
          </section>
        </div>

        {/* 右列：流量维度排行卡片 */}
        <section className="glass-card flex flex-col rounded-2xl p-5 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <span className="meta-label">{t("activity.traffic")}</span>
            <div className="glass-well inline-flex rounded-xl p-0.5">
              {BREAKDOWN_TABS.map((tab) => {
                const active = breakdownTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setBreakdownTab(tab.id)}
                    className={`tactile rounded-lg px-3 py-1 text-[11px] font-semibold ${
                      active
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {t(tab.labelKey)}
                  </button>
                );
              })}
            </div>
          </div>

          {breakdownEntries.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 py-12 text-center">
              <Activity className="h-6 w-6 text-[var(--text-muted)]" />
              <span className="text-[12px] font-medium text-[var(--text-muted)]">
                {t("activity.emptyTraffic")}
              </span>
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              {breakdownEntries.map((item) => {
                const pct = Math.max(
                  4,
                  Math.min(100, (item.total / maxBucketTotal) * 100),
                );
                return (
                  <div key={item.name} className="space-y-1">
                    <div className="flex items-center justify-between gap-3 text-[12px]">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="glass-well flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-[var(--text-secondary)]">
                          <BucketIcon className="h-3 w-3" />
                        </span>
                        <span
                          className="truncate font-medium text-[var(--text-primary)]"
                          title={item.name}
                        >
                          {item.name}
                        </span>
                      </div>
                      <span className="font-mono-num shrink-0 text-[11px] font-semibold text-[var(--text-secondary)]">
                        {formatBytesInline(item.total)}
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--glass-subtle)]">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-sky-500/80 to-cyan-400/80 transition-[width] duration-300"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* 连接明细检查器（活跃/最近 + 多维搜索 + 快建规则） */}
      <ConnectionsInspector
        connections={snapshot.connections ?? EMPTY_CONNECTIONS}
        recentConnections={snapshot.recentConnections ?? EMPTY_CONNECTIONS}
        onQuickAddRule={onQuickAddRule}
      />
    </div>
  );
}
