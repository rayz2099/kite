import { useState, type FormEvent } from "react";
import {
  ArrowUpRight,
  Calendar,
  Check,
  ChevronDown,
  Clock,
  Copy,
  FileCode2,
  FileText,
  Filter,
  FolderOpen,
  Globe,
  Layers,
  Link2,
  ListFilter,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Rss,
  Trash2,
  X,
} from "lucide-react";
import {
  pickSubscriptionFile,
  type AddSubscriptionInput,
  type SubscriptionFormat,
  type SubscriptionItem,
  type UpdateSubscriptionInput,
} from "../api/kite";
import {
  formatSubscriptionFormat,
  useI18n,
  type Locale,
  type MessageKey,
} from "../i18n";

interface SourcesPageProps {
  subscriptions: SubscriptionItem[];
  busySubAction: Record<
    string,
    "refresh" | "apply" | "delete" | "proxy" | "kiteRules" | undefined
  >;
  adding: boolean;
  onAdd: (input: AddSubscriptionInput) => Promise<void>;
  onUpdate: (id: string, input: UpdateSubscriptionInput) => Promise<void>;
  onRefresh: (id: string, useProxy: boolean) => void;
  onToggleProxy: (id: string, useProxy: boolean) => void;
  onToggleKiteRules: (id: string, enabled: boolean) => void;
  onApply: (id: string) => void;
  onDelete: (id: string) => void;
}

const FORMAT_OPTIONS: Array<{
  value: SubscriptionFormat;
  labelKey: MessageKey;
}> = [
  { value: "auto", labelKey: "format.auto" },
  { value: "clash", labelKey: "format.clash" },
  { value: "ss-url", labelKey: "format.ss-url" },
  { value: "ss-url-b64", labelKey: "format.ss-url-b64" },
  { value: "singbox", labelKey: "format.singbox" },
];

/** 按当前语言格式化订阅最近更新时间。 */
function formatUpdatedAt(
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

/** 从本地文件路径提取不含扩展名的文件名，用于在名称留空时自动填充订阅名。 */
function baseNameWithoutExt(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  const fileName = segments[segments.length - 1] ?? "";
  const dotIdx = fileName.lastIndexOf(".");
  if (dotIdx <= 0) {
    return fileName;
  }
  return fileName.slice(0, dotIdx);
}

/** 将字节数格式化为紧凑可读单位，供订阅流量进度条展示。 */
function formatQuotaBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = safe;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const fixed = val >= 100 || idx === 0 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(fixed)} ${units[idx]}`;
}

/** 按当前语言格式化 Unix 秒级到期时间。 */
function formatExpireDate(unixSec: number, locale: Locale): string {
  const date = new Date(unixSec * 1000);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return date.toLocaleDateString(locale === "zh" ? "zh-CN" : "en-US", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

/** 将后端返回的订阅格式值归一化到表单下拉选项，避免编辑态回填错位。 */
function normalizeFormat(raw: string | undefined): SubscriptionFormat {
  switch ((raw ?? "").toLowerCase()) {
    case "clash":
      return "clash";
    case "ss-url":
      return "ss-url";
    case "ss-url-b64":
      return "ss-url-b64";
    case "singbox":
    case "sing-box":
      return "singbox";
    default:
      return "auto";
  }
}

/** 订阅页：图标优先的新增/编辑抽屉与毛玻璃订阅行卡片。 */
export function SourcesPage({
  subscriptions,
  busySubAction,
  adding,
  onAdd,
  onUpdate,
  onRefresh,
  onToggleProxy,
  onToggleKiteRules,
  onApply,
  onDelete,
}: SourcesPageProps) {
  const { locale, t } = useI18n();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [sourceMode, setSourceMode] = useState<"url" | "file">("url");
  const [name, setName] = useState("");
  const [remoteUrl, setRemoteUrl] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [excludePattern, setExcludePattern] = useState("");
  const [format, setFormat] = useState<SubscriptionFormat>("auto");
  const [useProxy, setUseProxy] = useState(false);
  const [pickingFile, setPickingFile] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const activeSource = sourceMode === "file" ? localPath : remoteUrl;

  /** 重置抽屉表单字段与编辑态，防止新建与编辑状态互相污染。 */
  function resetForm() {
    setEditingId(null);
    setSourceMode("url");
    setName("");
    setRemoteUrl("");
    setLocalPath("");
    setExcludePattern("");
    setFormat("auto");
    setUseProxy(false);
    setPickError(null);
  }

  /** 以指定订阅源的当前配置回填抽屉并进入编辑模式。 */
  function openEditDrawer(sub: SubscriptionItem) {
    const isFile = sub.sourceKind === "file";
    setEditingId(sub.id);
    setSourceMode(isFile ? "file" : "url");
    setName(sub.name);
    setRemoteUrl(isFile ? "" : sub.url);
    setLocalPath(isFile ? sub.url : "");
    setExcludePattern(sub.excludePattern ?? "");
    setFormat(normalizeFormat(sub.format));
    setUseProxy(isFile ? false : Boolean(sub.useProxy));
    setPickError(null);
    setDrawerOpen(true);
  }

  function closeDrawer() {
    setDrawerOpen(false);
    resetForm();
  }

  async function handlePickFile() {
    setPickingFile(true);
    setPickError(null);
    try {
      const selected = await pickSubscriptionFile();
      if (!selected) {
        return;
      }
      setLocalPath(selected);
      if (!name.trim()) {
        const inferred = baseNameWithoutExt(selected);
        if (inferred) {
          setName(inferred);
        }
      }
    } catch (err) {
      setPickError(err instanceof Error ? err.message : String(err));
    } finally {
      setPickingFile(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmedName = name.trim();
    const trimmedSource = activeSource.trim();
    if (!trimmedName || !trimmedSource) {
      return;
    }
    const payload: AddSubscriptionInput = {
      name: trimmedName,
      url: trimmedSource,
      format,
      useProxy: sourceMode === "url" ? useProxy : false,
      excludePattern: excludePattern.trim(),
    };
    if (editingId) {
      await onUpdate(editingId, payload);
    } else {
      await onAdd(payload);
    }
    closeDrawer();
  }

  async function handleCopyURL(id: string, rawURL: string) {
    try {
      await navigator.clipboard.writeText(rawURL);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 1500);
    } catch {
      // WebView 未授予剪贴板权限时静默忽略，避免打断主流程
    }
  }

  return (
    <div className="space-y-4">
      <header className="flex items-center justify-between gap-3">
        <h1 className="page-title">{t("sources.title")}</h1>

        <button
          type="button"
          onClick={() => {
            if (drawerOpen) {
              closeDrawer();
            } else {
              resetForm();
              setDrawerOpen(true);
            }
          }}
          className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-zinc-800 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
        >
          {drawerOpen ? (
            <X className="h-3.5 w-3.5" />
          ) : (
            <Plus className="h-3.5 w-3.5" />
          )}
          <span>{drawerOpen ? t("sources.close") : t("sources.add")}</span>
        </button>
      </header>

      {drawerOpen && (
        <form
          onSubmit={handleSubmit}
          className="glass-card space-y-3 rounded-2xl p-4"
        >
          {/* 来源类型二选一分段开关：HTTP 链接 / 本地文件 */}
          <div className="flex items-center justify-between gap-2">
            <div className="glass-well inline-flex rounded-xl p-0.5">
              <button
                type="button"
                onClick={() => {
                  setSourceMode("url");
                  setPickError(null);
                }}
                className={`tactile inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                  sourceMode === "url"
                    ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <Link2 className="h-3 w-3" />
                <span>{t("sources.sourceUrl")}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSourceMode("file");
                  setPickError(null);
                }}
                className={`tactile inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                  sourceMode === "file"
                    ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <FileText className="h-3 w-3" />
                <span>{t("sources.sourceFile")}</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("sources.namePlaceholder")}
              className="glass-input rounded-xl px-3 py-2 text-[12px] placeholder:text-[var(--text-muted)]"
            />
            {sourceMode === "url" ? (
              <input
                type="url"
                required
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
                placeholder={t("sources.urlPlaceholder")}
                className="glass-input font-mono-num rounded-xl px-3 py-2 text-[12px] placeholder:text-[var(--text-muted)] sm:col-span-2"
              />
            ) : (
              <div className="flex items-center gap-1.5 sm:col-span-2">
                <input
                  type="text"
                  required
                  value={localPath}
                  onChange={(e) => setLocalPath(e.target.value)}
                  placeholder={t("sources.filePlaceholder")}
                  className="glass-input font-mono-num min-w-0 flex-1 rounded-xl px-3 py-2 text-[12px] placeholder:text-[var(--text-muted)]"
                />
                <button
                  type="button"
                  disabled={pickingFile}
                  onClick={() => void handlePickFile()}
                  title={t("sources.browseFile")}
                  aria-label={t("sources.browseFile")}
                  className="tactile glass-pill inline-flex shrink-0 items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                >
                  {pickingFile ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <FolderOpen className="h-3.5 w-3.5" />
                  )}
                  <span>{t("sources.browseFile")}</span>
                </button>
              </div>
            )}
          </div>

          {/* 可选节点排除正则输入 */}
          <div className="relative">
            <Filter className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <input
              type="text"
              value={excludePattern}
              onChange={(e) => setExcludePattern(e.target.value)}
              placeholder={t("sources.excludePlaceholder")}
              className="glass-input font-mono-num w-full rounded-xl py-1.5 pl-8 pr-3 text-[11px] placeholder:text-[var(--text-muted)]"
            />
          </div>

          {pickError && (
            <p className="rounded-xl bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-700 dark:text-rose-300">
              {pickError}
            </p>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative inline-flex items-center">
                <select
                  value={format}
                  onChange={(e) =>
                    setFormat(e.target.value as SubscriptionFormat)
                  }
                  aria-label={t("sources.formatLabel")}
                  title={t("sources.formatLabel")}
                  className="glass-input cursor-pointer appearance-none rounded-xl py-1 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                >
                  {FORMAT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {t(opt.labelKey)}
                    </option>
                  ))}
                </select>
                <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
              </div>

              {/* 仅 HTTP 链接模式展示直连 / 走代理分段开关 */}
              {sourceMode === "url" && (
                <div className="glass-well inline-flex rounded-xl p-0.5">
                  <button
                    type="button"
                    onClick={() => setUseProxy(false)}
                    className={`tactile inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      !useProxy
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <ArrowUpRight className="h-3 w-3" />
                    <span>{t("sources.direct")}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setUseProxy(true)}
                    className={`tactile inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      useProxy
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <Globe className="h-3 w-3" />
                    <span>{t("sources.proxy")}</span>
                  </button>
                </div>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={closeDrawer}
                className="tactile glass-pill rounded-full px-3 py-1.5 text-[12px] font-medium text-[var(--text-secondary)]"
              >
                {t("common.cancel")}
              </button>
              <button
                type="submit"
                disabled={adding || !name.trim() || !activeSource.trim()}
                className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
              >
                {adding ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : editingId ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Plus className="h-3.5 w-3.5" />
                )}
                <span>
                  {editingId
                    ? t("common.save")
                    : sourceMode === "file"
                      ? t("sources.saveAndImport")
                      : t("sources.saveAndFetch")}
                </span>
              </button>
            </div>
          </div>
        </form>
      )}

      {subscriptions.length === 0 ? (
        <div className="glass-card flex flex-col items-center justify-center gap-2 rounded-2xl py-12 text-center">
          <Rss className="h-6 w-6 text-[var(--text-muted)]" />
          <p className="text-[13px] font-medium text-[var(--text-secondary)]">
            {t("sources.emptyTitle")}
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {subscriptions.map((sub) => {
            const action = busySubAction[sub.id];
            const isConfirmingDelete = confirmDeleteId === sub.id;
            const isLocalFile = sub.sourceKind === "file";
            const isNativeSingBox =
              sub.format.toLowerCase() === "sing-box" ||
              sub.format.toLowerCase() === "singbox";
            const usedBytes = sub.uploadBytes + sub.downloadBytes;
            const hasQuota = sub.totalBytes > 0;
            const quotaRatio = hasQuota
              ? Math.min(1, Math.max(0, usedBytes / sub.totalBytes))
              : 0;
            const quotaPercent = Math.round(quotaRatio * 100);
            const hasExpire = sub.expireUnix > 0;
            const isExpired = hasExpire && sub.expireUnix * 1000 < Date.now();
            const expireDateText = hasExpire
              ? formatExpireDate(sub.expireUnix, locale)
              : "";
            const copyLabel = isLocalFile
              ? t("sources.copyPath")
              : t("sources.copyUrl");

            const isEditing = drawerOpen && editingId === sub.id;
            const applyDisabled =
              Boolean(action) || (sub.applied && !sub.hasDraft);

            return (
              <article
                key={sub.id}
                className={`glass-card rounded-2xl p-4 ${
                  sub.applied
                    ? "border-emerald-500/45"
                    : isEditing
                      ? "border-sky-500/45"
                      : ""
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-[14px] font-semibold tracking-tight text-[var(--text-primary)]">
                        {sub.name}
                      </h3>
                      {sub.applied && (
                        <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/14 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                          <span>{t("badge.applied")}</span>
                        </span>
                      )}
                      <span className="glass-well font-mono-num rounded-full px-2 py-0.5 text-[10px] font-medium text-[var(--text-muted)]">
                        {formatSubscriptionFormat(sub.format, t)}
                      </span>
                      {isNativeSingBox && (
                        <button
                          type="button"
                          disabled={Boolean(action)}
                          onClick={() =>
                            onToggleKiteRules(sub.id, !sub.useKiteRules)
                          }
                          title={t("sources.toggleKiteRulesHint")}
                          className={`tactile inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold disabled:opacity-45 ${
                            sub.useKiteRules
                              ? "bg-indigo-500/14 text-indigo-700 hover:bg-indigo-500/22 dark:text-indigo-300"
                              : "glass-well text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          {action === "kiteRules" ? (
                            <Loader2 className="h-2.5 w-2.5 animate-spin" />
                          ) : sub.useKiteRules ? (
                            <ListFilter className="h-2.5 w-2.5" />
                          ) : (
                            <FileCode2 className="h-2.5 w-2.5" />
                          )}
                          <span>
                            {sub.useKiteRules
                              ? t("sources.kiteRules")
                              : t("sources.nativeRules")}
                          </span>
                        </button>
                      )}
                      {isLocalFile ? (
                        <span className="glass-well inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]">
                          <FileText className="h-2.5 w-2.5" />
                          <span>{t("sources.localBadge")}</span>
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={Boolean(action)}
                          onClick={() => onToggleProxy(sub.id, !sub.useProxy)}
                          title={t("sources.toggleProxyHint")}
                          className={`tactile inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold disabled:opacity-45 ${
                            sub.useProxy
                              ? "bg-sky-500/14 text-sky-700 hover:bg-sky-500/22 dark:text-sky-300"
                              : "glass-well text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          {action === "proxy" ? (
                            <Loader2 className="h-2.5 w-2.5 animate-spin" />
                          ) : sub.useProxy ? (
                            <Globe className="h-2.5 w-2.5" />
                          ) : (
                            <ArrowUpRight className="h-2.5 w-2.5" />
                          )}
                          <span>
                            {sub.useProxy
                              ? t("sources.proxy")
                              : t("sources.direct")}
                          </span>
                        </button>
                      )}
                      {hasExpire && (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium font-mono-num ${
                            isExpired
                              ? "bg-rose-500/12 text-rose-700 dark:text-rose-300"
                              : "glass-well text-[var(--text-secondary)]"
                          }`}
                        >
                          <Calendar className="h-2.5 w-2.5" />
                          <span>
                            {isExpired
                              ? t("sources.expired")
                              : t("sources.expiresOn", {
                                  date: expireDateText,
                                })}
                          </span>
                        </span>
                      )}
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)]">
                      <span className="inline-flex items-center gap-1 font-mono-num">
                        <Layers className="h-3 w-3" />
                        <strong className="font-semibold text-[var(--text-secondary)]">
                          {sub.nodeCount}
                        </strong>
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono-num">
                        <Clock className="h-3 w-3" />
                        <span>
                          {formatUpdatedAt(
                            sub.updatedAt,
                            locale,
                            t("common.never"),
                          )}
                        </span>
                      </span>
                      <code
                        className="selectable max-w-xs truncate font-mono-num"
                        title={sub.url}
                      >
                        {sub.url}
                      </code>
                    </div>

                    {hasQuota && (
                      <div className="mt-2 max-w-sm space-y-1">
                        <div className="flex items-center justify-between gap-2 text-[10px] font-mono-num text-[var(--text-muted)]">
                          <span>
                            {formatQuotaBytes(usedBytes)} /{" "}
                            {formatQuotaBytes(sub.totalBytes)}
                          </span>
                          <span>{quotaPercent}%</span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-500/15">
                          <div
                            className={`h-full rounded-full transition-all ${
                              quotaRatio >= 0.95
                                ? "bg-rose-500"
                                : quotaRatio >= 0.8
                                  ? "bg-amber-500"
                                  : "bg-emerald-500"
                            }`}
                            style={{ width: `${quotaPercent}%` }}
                          />
                        </div>
                      </div>
                    )}

                    {sub.lastError && (
                      <p className="mt-2 rounded-xl bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-700 dark:text-rose-300">
                        {sub.lastError}
                      </p>
                    )}
                  </div>

                  {/* 图标优先操作按钮组 */}
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleCopyURL(sub.id, sub.url)}
                      title={
                        copiedId === sub.id ? t("sources.copied") : copyLabel
                      }
                      aria-label={
                        copiedId === sub.id ? t("sources.copied") : copyLabel
                      }
                      className="tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      {copiedId === sub.id ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>

                    <button
                      type="button"
                      disabled={Boolean(action)}
                      onClick={() => openEditDrawer(sub)}
                      title={t("sources.edit")}
                      aria-label={t("sources.edit")}
                      className={`tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full disabled:opacity-45 ${
                        isEditing
                          ? "text-[var(--text-primary)]"
                          : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>

                    <button
                      type="button"
                      disabled={Boolean(action)}
                      onClick={() =>
                        onRefresh(sub.id, isLocalFile ? false : sub.useProxy)
                      }
                      title={t("sources.refresh")}
                      aria-label={t("sources.refresh")}
                      className="tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${
                          action === "refresh" ? "animate-spin" : ""
                        }`}
                      />
                    </button>

                    <button
                      type="button"
                      disabled={applyDisabled}
                      onClick={() => onApply(sub.id)}
                      title={t("sources.apply")}
                      className={`tactile inline-flex h-8 items-center gap-1 rounded-full px-3 text-[11px] font-semibold ${
                        applyDisabled
                          ? "cursor-not-allowed bg-zinc-500/12 text-[var(--text-muted)]"
                          : "bg-zinc-900 text-white hover:bg-zinc-800 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
                      }`}
                    >
                      {action === "apply" ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Check className="h-3.5 w-3.5" />
                      )}
                      <span>{t("sources.apply")}</span>
                    </button>

                    {isConfirmingDelete ? (
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          disabled={Boolean(action)}
                          onClick={() => {
                            setConfirmDeleteId(null);
                            onDelete(sub.id);
                          }}
                          className="tactile rounded-full bg-rose-600 px-2.5 py-1.5 text-[11px] font-semibold text-white hover:bg-rose-700"
                        >
                          {t("common.confirm")}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="tactile glass-pill rounded-full px-2.5 py-1.5 text-[11px] font-medium text-[var(--text-secondary)]"
                        >
                          {t("common.cancel")}
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        disabled={Boolean(action)}
                        onClick={() => setConfirmDeleteId(sub.id)}
                        title={t("sources.deleteTitle")}
                        aria-label={t("sources.deleteTitle")}
                        className="tactile glass-pill flex h-8 w-8 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-rose-600 disabled:opacity-45 dark:hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
