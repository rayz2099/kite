import type { MessageKey } from "../i18n";

export function errorCategoryMeta(cat?: string): {
  titleKey: MessageKey;
  hintKey?: MessageKey;
  className: string;
} | null {
  switch (cat) {
    case "cert_untrusted":
      return {
        titleKey: "capture.errCertUntrusted",
        hintKey: "capture.errCertUntrustedHint",
        className: "bg-rose-500/14 text-rose-700 dark:text-rose-300",
      };
    case "protocol_incompat":
      return {
        titleKey: "capture.errProtocolIncompat",
        hintKey: "capture.errProtocolIncompatHint",
        className: "bg-amber-500/14 text-amber-700 dark:text-amber-300",
      };
    case "conn_aborted":
      return {
        titleKey: "capture.errConnAborted",
        hintKey: "capture.errConnAbortedHint",
        className: "bg-zinc-500/15 text-zinc-700 dark:text-zinc-300",
      };
    case "origin_error":
      return {
        titleKey: "capture.errOriginError",
        hintKey: "capture.errOriginErrorHint",
        className: "bg-orange-500/14 text-orange-700 dark:text-orange-300",
      };
    case "bypass":
      return {
        titleKey: "capture.errBypass",
        className: "bg-amber-500/14 text-amber-700 dark:text-amber-300",
      };
    default:
      return null;
  }
}

export function kindLabelKey(kind?: string): MessageKey {
  switch (kind) {
    case "websocket":
      return "capture.kindWebsocket";
    case "h2_stream":
      return "capture.kindH2Stream";
    case "tls_error":
      return "capture.kindTlsError";
    case "bypass":
      return "capture.kindBypass";
    case "http":
      return "capture.kindHttp";
    default:
      return "capture.kindHttps";
  }
}

export function wsStateMeta(state?: string): {
  labelKey: MessageKey;
  className: string;
} | null {
  switch (state) {
    case "open":
      return {
        labelKey: "capture.wsOpen",
        className: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
      };
    case "closed":
      return {
        labelKey: "capture.wsClosed",
        className: "bg-zinc-500/15 text-zinc-700 dark:text-zinc-300",
      };
    case "rejected":
      return {
        labelKey: "capture.wsRejected",
        className: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
      };
    case "error":
      return {
        labelKey: "capture.wsError",
        className: "bg-rose-500/15 text-rose-700 dark:text-rose-300",
      };
    default:
      return null;
  }
}
