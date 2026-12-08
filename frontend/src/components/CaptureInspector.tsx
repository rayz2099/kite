import { useMemo, useState } from "react";
import { AlertTriangle, Check, Link2, Terminal } from "lucide-react";
import type { Entry } from "../api/kite";
import { useI18n } from "../i18n";

type InspectorTab =
  | "overview"
  | "reqHeaders"
  | "reqBody"
  | "respHeaders"
  | "respBody";

interface CaptureInspectorProps {
  entry: Entry | null;
  loading: boolean;
  onCopyCurl: (id: string) => Promise<void>;
}

/** 格式化正文内容；仅当内容本身合法 JSON 且启用 pretty 开关时展开缩进，不掩盖格式错误。 */
function formatBodyText(raw: string, pretty: boolean): string {
  if (!pretty || !raw) {
    return raw;
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    return raw;
  }
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return raw;
  }
}

function formatByteCount(bytes: number): string {
  if (!bytes || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function renderHeadersTable(
  headers: Record<string, string[]> | undefined,
  emptyText: string,
) {
  const keys = Object.keys(headers ?? {}).sort((a, b) =>
    a.toLowerCase().localeCompare(b.toLowerCase()),
  );
  if (keys.length === 0) {
    return (
      <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
        {emptyText}
      </div>
    );
  }
  return (
    <div className="divide-y divide-[var(--glass-divider)] text-[12px]">
      {keys.map((k) => (
        <div key={k} className="grid grid-cols-[180px_1fr] gap-3 py-1.5">
          <span className="truncate font-mono font-medium text-[var(--text-secondary)]">
            {k}
          </span>
          <span className="break-all font-mono text-[var(--text-primary)]">
            {(headers?.[k] ?? []).join(", ")}
          </span>
        </div>
      ))}
    </div>
  );
}

/** 右侧请求/响应明文详情检查器：提供概览、头表、JSON 美化与一键复制 cURL。 */
export function CaptureInspector({
  entry,
  loading,
  onCopyCurl,
}: CaptureInspectorProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<InspectorTab>("respBody");
  const [prettyJson, setPrettyJson] = useState(true);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const fullUrl = useMemo(() => {
    if (!entry) {
      return "";
    }
    const scheme = entry.scheme || "https";
    return `${scheme}://${entry.host}${entry.path}`;
  }, [entry]);

  if (!entry) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-center text-[12px] text-[var(--text-muted)]">
        {loading ? "..." : t("capture.selectHint")}
      </div>
    );
  }

  const tabs: Array<{ id: InspectorTab; label: string }> = [
    { id: "overview", label: t("capture.tabOverview") },
    { id: "reqHeaders", label: t("capture.tabReqHeaders") },
    { id: "reqBody", label: t("capture.tabReqBody") },
    { id: "respHeaders", label: t("capture.tabRespHeaders") },
    { id: "respBody", label: t("capture.tabRespBody") },
  ];

  async function handleCurl() {
    if (!entry) {
      return;
    }
    await onCopyCurl(entry.id);
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 1500);
  }

  async function handleCopyUrl() {
    await navigator.clipboard.writeText(fullUrl);
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 1500);
  }

  const reqBodyText = formatBodyText(entry.decodedRequestBody ?? "", prettyJson);
  const respBodyText = formatBodyText(
    entry.decodedResponseBody ?? "",
    prettyJson,
  );

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* 顶部 URL、状态与导出动作条 */}
      <div className="shrink-0 space-y-2 border-b border-[var(--glass-divider)] p-3">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-300">
                {entry.method}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                  entry.status >= 400
                    ? "bg-rose-500/15 text-rose-600 dark:text-rose-300"
                    : entry.status >= 300
                      ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                      : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                }`}
              >
                {entry.status || "-"}
              </span>
              {entry.alpn && (
                <span className="rounded bg-[var(--glass-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
                  {entry.alpn}
                </span>
              )}
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                {entry.durationMs} ms
              </span>
            </div>
            <div className="mt-1 break-all font-mono text-[12px] font-medium text-[var(--text-primary)]">
              {fullUrl}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() => void handleCopyUrl()}
              className="glass-pill inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {copiedUrl ? (
                <Check className="h-3 w-3 text-emerald-500" />
              ) : (
                <Link2 className="h-3 w-3" />
              )}
              <span>{copiedUrl ? t("capture.copied") : t("capture.copyUrl")}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCurl()}
              className="glass-pill inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {copiedCurl ? (
                <Check className="h-3 w-3 text-emerald-500" />
              ) : (
                <Terminal className="h-3 w-3" />
              )}
              <span>
                {copiedCurl ? t("capture.copied") : t("capture.copyCurl")}
              </span>
            </button>
          </div>
        </div>

        {(entry.warning ||
          !entry.complete ||
          entry.requestBodyTruncated ||
          entry.responseBodyTruncated) && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg bg-amber-500/12 px-2.5 py-1 text-[11px] text-amber-700 dark:text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            {!entry.complete && <span>{t("capture.streamingNotice")}</span>}
            {(entry.requestBodyTruncated || entry.responseBodyTruncated) && (
              <span>{t("capture.truncatedNotice")}</span>
            )}
            {entry.warning && <span className="font-mono">{entry.warning}</span>}
          </div>
        )}

        {/* 标签切换与 JSON 美化开关 */}
        <div className="flex items-center justify-between gap-2 pt-0.5">
          <div className="flex flex-wrap gap-1">
            {tabs.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors ${
                  tab === item.id
                    ? "glass-pill text-[var(--text-primary)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {(tab === "reqBody" || tab === "respBody") && (
            <button
              type="button"
              onClick={() => setPrettyJson((v) => !v)}
              className="rounded-lg bg-[var(--glass-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {prettyJson ? t("capture.prettyJson") : t("capture.rawBody")}
            </button>
          )}
        </div>
      </div>

      {/* 主体检查内容区 */}
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        {tab === "overview" && (
          <div className="grid grid-cols-[120px_1fr] gap-y-2 text-[12px]">
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewScheme")}
            </span>
            <span className="font-mono">{entry.scheme || "-"}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewHost")}
            </span>
            <span className="font-mono">{entry.host}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewPath")}
            </span>
            <span className="break-all font-mono">{entry.path}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewStatus")}
            </span>
            <span className="font-mono">{entry.status}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewProcess")}
            </span>
            <span className="font-mono">
              {entry.processName
                ? `${entry.processName}${entry.processId ? ` (${entry.processId})` : ""}`
                : "-"}
            </span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewClientIp")}
            </span>
            <span className="font-mono">{entry.clientIp || "-"}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewAlpn")}
            </span>
            <span className="font-mono">{entry.alpn || "-"}</span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewReqSize")}
            </span>
            <span className="font-mono">
              {formatByteCount(entry.requestBodySize)}
            </span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewRespSize")}
            </span>
            <span className="font-mono">
              {formatByteCount(entry.responseBodySize)}
            </span>
            <span className="text-[var(--text-muted)]">
              {t("capture.overviewDuration")}
            </span>
            <span className="font-mono">{entry.durationMs} ms</span>
          </div>
        )}

        {tab === "reqHeaders" &&
          renderHeadersTable(entry.requestHeaders, t("capture.noHeaders"))}

        {tab === "respHeaders" &&
          renderHeadersTable(entry.responseHeaders, t("capture.noHeaders"))}

        {tab === "reqBody" && (
          <BodyPreview
            text={reqBodyText}
            binary={Boolean(entry.requestBinary)}
            emptyLabel={t("capture.emptyBody")}
            binaryLabel={t("capture.binaryBody")}
          />
        )}

        {tab === "respBody" && (
          <BodyPreview
            text={respBodyText}
            binary={Boolean(entry.responseBinary)}
            emptyLabel={t("capture.emptyBody")}
            binaryLabel={t("capture.binaryBody")}
          />
        )}
      </div>
    </div>
  );
}

function BodyPreview({
  text,
  binary,
  emptyLabel,
  binaryLabel,
}: {
  text: string;
  binary: boolean;
  emptyLabel: string;
  binaryLabel: string;
}) {
  if (binary) {
    return (
      <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
        {binaryLabel}
      </div>
    );
  }
  if (!text) {
    return (
      <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
        {emptyLabel}
      </div>
    );
  }
  return (
    <pre className="whitespace-pre-wrap break-words rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--text-primary)]">
      {text}
    </pre>
  );
}
