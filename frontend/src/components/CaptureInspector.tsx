import { useMemo, useState } from "react";
import { AlertTriangle, Check, Copy, Link2, Terminal, X } from "lucide-react";
import type { Entry } from "../api/kite";
import { useI18n } from "../i18n";
import { CaptureBodyView, type BodyViewMode } from "./CaptureBodyView";

type InspectorTab =
  | "overview"
  | "reqHeaders"
  | "reqBody"
  | "respHeaders"
  | "respBody"
  | "rawHttp";

interface CaptureInspectorProps {
  entry: Entry | null;
  loading: boolean;
  onCopyCurl: (id: string) => Promise<void>;
  onClose?: () => void;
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

function formatFormatLabel(fmt?: string): string {
  switch (fmt) {
    case "grpc":
      return "gRPC";
    case "protobuf":
      return "Protobuf";
    case "json":
      return "JSON";
    case "sse":
      return "SSE";
    case "form":
      return "Form";
    case "image":
      return "Image";
    case "binary":
      return "Binary";
    case "text":
      return "Text";
    default:
      return "";
  }
}

function renderHeadersTable(
  headers: Record<string, string[]> | undefined,
  emptyText: string,
  highlightKeys?: string[],
) {
  const keys = Object.keys(headers ?? {}).sort((a, b) =>
    a.toLowerCase().localeCompare(b.toLowerCase()),
  );
  if (keys.length === 0) {
    return (
      <div className="py-6 text-center text-[12px] text-[var(--text-muted)]">
        {emptyText}
      </div>
    );
  }
  const hiSet = new Set((highlightKeys ?? []).map((k) => k.toLowerCase()));
  return (
    <div className="divide-y divide-[var(--glass-divider)] text-[12px]">
      {keys.map((k) => {
        const highlight = hiSet.has(k.toLowerCase());
        return (
          <div key={k} className="grid grid-cols-[180px_1fr] gap-3 py-1.5">
            <span
              className={`truncate font-mono font-medium ${
                highlight
                  ? "text-sky-600 dark:text-sky-300"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              {k}
            </span>
            <span className="break-all font-mono text-[var(--text-primary)]">
              {(headers?.[k] ?? []).join(", ")}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function formatRawHeaders(headers?: Record<string, string[]>): string {
  if (!headers) {
    return "";
  }
  return Object.keys(headers)
    .sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()))
    .flatMap((k) => (headers[k] ?? []).map((v) => `${k}: ${v}`))
    .join("\n");
}

function buildRawHTTPText(entry: Entry): string {
  const proto = entry.alpn === "h2" ? "HTTP/2" : "HTTP/1.1";
  const reqHead = `${entry.method} ${entry.path || "/"} ${proto}\nHost: ${entry.host}`;
  const reqHdrs = formatRawHeaders(entry.requestHeaders);
  const reqBody = entry.decodedRequestBody || entry.requestBodyHex || "";

  const respHead = `${proto} ${entry.status || 0}`;
  const respHdrs = formatRawHeaders(entry.responseHeaders);
  const trailerHdrs = formatRawHeaders(entry.responseTrailers);
  const respBody = entry.decodedResponseBody || entry.responseBodyHex || "";

  return [
    [reqHead, reqHdrs].filter(Boolean).join("\n") + (reqBody ? `\n\n${reqBody}` : ""),
    [respHead, respHdrs, trailerHdrs ? `# Trailers\n${trailerHdrs}` : ""]
      .filter(Boolean)
      .join("\n") + (respBody ? `\n\n${respBody}` : ""),
  ].join("\n\n────────────────────────\n\n");
}

/** 抓包明文详情检查器：支持 Auto/Hex/Raw 视图切换、gRPC/Protobuf 解码、Trailers 与 Raw HTTP 完整报文。 */
export function CaptureInspector({
  entry,
  loading,
  onCopyCurl,
  onClose,
}: CaptureInspectorProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<InspectorTab>("respBody");
  const [viewMode, setViewMode] = useState<BodyViewMode>("auto");
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedBody, setCopiedBody] = useState(false);

  const fullUrl = useMemo(() => {
    if (!entry) {
      return "";
    }
    return `${entry.scheme || "https"}://${entry.host}${entry.path}`;
  }, [entry]);

  const rawHttpText = useMemo(
    () => (entry ? buildRawHTTPText(entry) : ""),
    [entry],
  );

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
    { id: "rawHttp", label: t("capture.tabRawHttp") },
  ];

  const isBodyTab = tab === "reqBody" || tab === "respBody";
  const activeFormat =
    tab === "reqBody"
      ? entry.requestBodyFormat
      : tab === "respBody"
        ? entry.responseBodyFormat
        : "";
  const formatLabel = formatFormatLabel(activeFormat);
  const hasTrailers =
    entry.responseTrailers && Object.keys(entry.responseTrailers).length > 0;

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

  async function handleCopyBody() {
    if (!entry) {
      return;
    }
    const text =
      tab === "reqBody"
        ? entry.decodedRequestBody || entry.requestBodyHex || ""
        : entry.decodedResponseBody || entry.responseBodyHex || "";
    if (!text) {
      return;
    }
    await navigator.clipboard.writeText(text);
    setCopiedBody(true);
    setTimeout(() => setCopiedBody(false), 1500);
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* 顶部 URL、状态与图标动作条 */}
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

          <div className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              title={copiedUrl ? t("capture.copied") : t("capture.copyUrl")}
              aria-label={t("capture.copyUrl")}
              onClick={() => void handleCopyUrl()}
              className="glass-pill inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {copiedUrl ? (
                <Check className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
            </button>
            <button
              type="button"
              title={copiedCurl ? t("capture.copied") : t("capture.copyCurl")}
              aria-label={t("capture.copyCurl")}
              onClick={() => void handleCurl()}
              className="glass-pill inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {copiedCurl ? (
                <Check className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Terminal className="h-3.5 w-3.5" />
              )}
            </button>
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                title={t("common.dismiss")}
                aria-label={t("common.dismiss")}
                className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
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

        {/* 标签栏 + 格式徽章 + Auto/Hex/Raw 切换 */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <div className="flex flex-wrap gap-1">
            {tabs.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-lg px-2 py-1 text-[11px] font-medium transition-colors ${
                  tab === item.id
                    ? "glass-pill text-[var(--text-primary)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {isBodyTab && (
            <div className="flex items-center gap-1.5">
              {formatLabel && (
                <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet-600 dark:text-violet-300">
                  {formatLabel}
                </span>
              )}
              <div className="inline-flex rounded-lg bg-[var(--glass-subtle)] p-0.5 text-[10.5px]">
                {(["auto", "hex", "raw"] as BodyViewMode[]).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setViewMode(mode)}
                    className={`rounded-md px-2 py-0.5 font-medium transition-colors ${
                      viewMode === mode
                        ? "glass-pill text-[var(--text-primary)]"
                        : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {mode === "auto"
                      ? t("capture.viewAuto")
                      : mode === "hex"
                        ? t("capture.viewHex")
                        : t("capture.viewRaw")}
                  </button>
                ))}
              </div>
              <button
                type="button"
                title={copiedBody ? t("capture.copied") : t("capture.copyBody")}
                aria-label={t("capture.copyBody")}
                onClick={() => void handleCopyBody()}
                className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-[var(--glass-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                {copiedBody ? (
                  <Check className="h-3 w-3 text-emerald-500" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* 主体检查内容区 */}
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        {tab === "overview" && (
          <div className="grid grid-cols-[120px_1fr] gap-y-2 text-[12px]">
            <span className="text-[var(--text-muted)]">{t("capture.overviewScheme")}</span>
            <span className="font-mono">{entry.scheme || "-"}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewHost")}</span>
            <span className="font-mono">{entry.host}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewPath")}</span>
            <span className="break-all font-mono">{entry.path}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewStatus")}</span>
            <span className="font-mono">{entry.status}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewProcess")}</span>
            <span className="font-mono">
              {entry.processName
                ? `${entry.processName}${entry.processId ? ` (${entry.processId})` : ""}`
                : "-"}
            </span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewClientIp")}</span>
            <span className="font-mono">{entry.clientIp || "-"}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewAlpn")}</span>
            <span className="font-mono">{entry.alpn || "-"}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewReqSize")}</span>
            <span className="font-mono">{formatByteCount(entry.requestBodySize)}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewRespSize")}</span>
            <span className="font-mono">{formatByteCount(entry.responseBodySize)}</span>
            <span className="text-[var(--text-muted)]">{t("capture.overviewDuration")}</span>
            <span className="font-mono">{entry.durationMs} ms</span>
          </div>
        )}

        {tab === "reqHeaders" &&
          renderHeadersTable(entry.requestHeaders, t("capture.noHeaders"))}

        {tab === "respHeaders" && (
          <div className="space-y-4">
            {renderHeadersTable(entry.responseHeaders, t("capture.noHeaders"))}
            {hasTrailers && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-sky-600 dark:text-sky-300">
                  {t("capture.trailers")}
                </div>
                {renderHeadersTable(entry.responseTrailers, t("capture.noHeaders"), [
                  "grpc-status",
                  "grpc-message",
                ])}
              </div>
            )}
          </div>
        )}

        {tab === "reqBody" && (
          <CaptureBodyView
            text={entry.decodedRequestBody ?? ""}
            format={entry.requestBodyFormat}
            hexDump={entry.requestBodyHex}
            binary={Boolean(entry.requestBinary)}
            viewMode={viewMode}
            emptyLabel={t("capture.emptyBody")}
            binaryLabel={t("capture.binaryBody")}
          />
        )}

        {tab === "respBody" && (
          <CaptureBodyView
            text={entry.decodedResponseBody ?? ""}
            format={entry.responseBodyFormat}
            hexDump={entry.responseBodyHex}
            base64={entry.responseBodyBase64}
            contentType={entry.contentType}
            binary={Boolean(entry.responseBinary)}
            viewMode={viewMode}
            emptyLabel={t("capture.emptyBody")}
            binaryLabel={t("capture.binaryBody")}
          />
        )}

        {tab === "rawHttp" && (
          <pre className="whitespace-pre-wrap break-words rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]">
            {rawHttpText}
          </pre>
        )}
      </div>
    </div>
  );
}
