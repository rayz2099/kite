import { useState, type FormEvent } from "react";
import {
  ArrowUpRight,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Globe,
  Layers,
  Loader2,
  Plus,
  RefreshCw,
  Rss,
  Trash2,
  X,
} from "lucide-react";
import type {
  AddSubscriptionInput,
  SubscriptionFormat,
  SubscriptionItem,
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
    "refresh" | "apply" | "delete" | "proxy" | undefined
  >;
  adding: boolean;
  onAdd: (input: AddSubscriptionInput) => Promise<void>;
  onRefresh: (id: string, useProxy: boolean) => void;
  onToggleProxy: (id: string, useProxy: boolean) => void;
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

/** 订阅页：图标优先的新增抽屉与毛玻璃订阅行卡片。 */
export function SourcesPage({
  subscriptions,
  busySubAction,
  adding,
  onAdd,
  onRefresh,
  onToggleProxy,
  onApply,
  onDelete,
}: SourcesPageProps) {
  const { locale, t } = useI18n();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [format, setFormat] = useState<SubscriptionFormat>("auto");
  const [useProxy, setUseProxy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmedName = name.trim();
    const trimmedURL = url.trim();
    if (!trimmedName || !trimmedURL) {
      return;
    }
    await onAdd({ name: trimmedName, url: trimmedURL, format, useProxy });
    setName("");
    setUrl("");
    setFormat("auto");
    setUseProxy(false);
    setDrawerOpen(false);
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
          onClick={() => setDrawerOpen((prev) => !prev)}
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
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("sources.namePlaceholder")}
              className="glass-input rounded-xl px-3 py-2 text-[12px] placeholder:text-[var(--text-muted)]"
            />
            <input
              type="url"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={t("sources.urlPlaceholder")}
              className="glass-input font-mono-num rounded-xl px-3 py-2 text-[12px] placeholder:text-[var(--text-muted)] sm:col-span-2"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="glass-well inline-flex rounded-xl p-0.5">
                {FORMAT_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setFormat(opt.value)}
                    className={`tactile rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                      format === opt.value
                        ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {t(opt.labelKey)}
                  </button>
                ))}
              </div>

              {/* 直连 / 走代理二选一分段开关 */}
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
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="tactile glass-pill rounded-full px-3 py-1.5 text-[12px] font-medium text-[var(--text-secondary)]"
              >
                {t("common.cancel")}
              </button>
              <button
                type="submit"
                disabled={adding || !name.trim() || !url.trim()}
                className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
              >
                {adding ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Plus className="h-3.5 w-3.5" />
                )}
                <span>{t("sources.saveAndFetch")}</span>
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

            return (
              <article
                key={sub.id}
                className={`glass-card rounded-2xl p-4 ${
                  sub.applied ? "border-emerald-500/45" : ""
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-[14px] font-semibold tracking-tight text-[var(--text-primary)]">
                        {sub.name}
                      </h3>
                      {sub.applied && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/14 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" />
                          <span>{t("badge.applied")}</span>
                        </span>
                      )}
                      {sub.hasDraft && (
                        <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                          {t("badge.draft")}
                        </span>
                      )}
                      <span className="glass-well font-mono-num rounded-full px-2 py-0.5 text-[10px] font-medium text-[var(--text-muted)]">
                        {formatSubscriptionFormat(sub.format, t)}
                      </span>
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
                        copiedId === sub.id
                          ? t("sources.copied")
                          : t("sources.copyUrl")
                      }
                      aria-label={
                        copiedId === sub.id
                          ? t("sources.copied")
                          : t("sources.copyUrl")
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
                      onClick={() => onRefresh(sub.id, sub.useProxy)}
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
                      disabled={Boolean(action) || (sub.applied && !sub.hasDraft)}
                      onClick={() => onApply(sub.id)}
                      title={t("sources.apply")}
                      className="tactile inline-flex h-8 items-center gap-1 rounded-full bg-zinc-900 px-3 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-35 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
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
