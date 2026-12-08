import { useMemo } from "react";

export type BodyViewMode = "auto" | "hex" | "raw";

interface CaptureBodyViewProps {
  text: string;
  format?: string;
  hexDump?: string;
  base64?: string;
  contentType?: string;
  binary?: boolean;
  viewMode: BodyViewMode;
  emptyLabel: string;
  binaryLabel: string;
}

function tryPrettyJSON(raw: string): string {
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

function tryParseRecord(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

/** 按媒体类型与视图模式渲染正文：支持 JSON/gRPC/Protobuf/Form/SSE/图片内联预览与对齐的 Hex+ASCII 视图。 */
export function CaptureBodyView({
  text,
  format,
  hexDump,
  base64,
  contentType,
  binary,
  viewMode,
  emptyLabel,
  binaryLabel,
}: CaptureBodyViewProps) {
  const prettyText = useMemo(() => {
    if (!text) {
      return "";
    }
    if (format === "json" || format === "grpc" || format === "protobuf") {
      return tryPrettyJSON(text);
    }
    return text;
  }, [text, format]);

  if (!text && !hexDump && !base64) {
    return (
      <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
        {emptyLabel}
      </div>
    );
  }

  // Hex 视图：优先展示 16 字节对齐的 OFFSET / HEX / ASCII。
  if (viewMode === "hex") {
    if (!hexDump) {
      return (
        <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
          {emptyLabel}
        </div>
      );
    }
    return (
      <pre className="overflow-x-auto whitespace-pre rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]">
        {hexDump}
      </pre>
    );
  }

  // Raw 视图：直接呈现未重排文本，纯二进制时回退展示 Hex。
  if (viewMode === "raw") {
    if (text) {
      return (
        <pre className="whitespace-pre-wrap break-words rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--text-primary)]">
          {text}
        </pre>
      );
    }
    if (hexDump) {
      return (
        <pre className="overflow-x-auto whitespace-pre rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]">
          {hexDump}
        </pre>
      );
    }
    return (
      <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
        {binaryLabel}
      </div>
    );
  }

  // Auto 智能预览：按格式选择最易读结构。
  if (format === "image" && base64) {
    const mime = (contentType || "image/png").split(";")[0].trim();
    return (
      <div className="flex flex-col items-center justify-center rounded-xl bg-[var(--glass-subtle)] p-4">
        <img
          src={`data:${mime};base64,${base64}`}
          alt={mime}
          className="max-h-64 rounded-lg border border-[var(--glass-divider)] object-contain shadow-sm"
        />
      </div>
    );
  }

  if (format === "form" && text) {
    const record = tryParseRecord(text);
    if (record) {
      const entries = Object.entries(record);
      return (
        <div className="divide-y divide-[var(--glass-divider)] rounded-xl bg-[var(--glass-subtle)] px-3 py-1 text-[11.5px]">
          {entries.map(([k, v]) => (
            <div key={k} className="grid grid-cols-[180px_1fr] gap-3 py-1.5">
              <span className="truncate font-mono font-medium text-[var(--text-secondary)]">
                {k}
              </span>
              <span className="break-all font-mono text-[var(--text-primary)]">
                {Array.isArray(v) ? v.join(", ") : String(v ?? "")}
              </span>
            </div>
          ))}
        </div>
      );
    }
  }

  if (format === "sse" && text) {
    const events = text
      .split(/\r?\n\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (events.length > 0) {
      return (
        <div className="space-y-1.5">
          {events.map((ev, idx) => (
            <pre
              key={idx}
              className="whitespace-pre-wrap break-words rounded-xl bg-[var(--glass-subtle)] px-3 py-2 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]"
            >
              {ev}
            </pre>
          ))}
        </div>
      );
    }
  }

  if (prettyText) {
    return (
      <pre className="whitespace-pre-wrap break-words rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--text-primary)]">
        {prettyText}
      </pre>
    );
  }

  if (binary && hexDump) {
    return (
      <pre className="overflow-x-auto whitespace-pre rounded-xl bg-[var(--glass-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]">
        {hexDump}
      </pre>
    );
  }

  return (
    <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
      {binaryLabel}
    </div>
  );
}
