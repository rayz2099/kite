import { useState, type FormEvent } from "react";
import { AlertCircle, Compass, Loader2, X } from "lucide-react";
import { matchRoute, type RouteMatchResult } from "../api/kite";
import { useI18n } from "../i18n";

type ProbeNetwork = "tcp" | "udp";

/** 返回路由动作对应的语义胶囊样式，保持与 RulesPage 一致。 */
function resultActionClass(action: string): string {
  const lower = action.toLowerCase();
  if (lower.includes("direct")) {
    return "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300";
  }
  if (lower.includes("reject") || lower.includes("block")) {
    return "bg-rose-500/14 text-rose-700 dark:text-rose-300";
  }
  return "bg-sky-500/14 text-sky-700 dark:text-sky-300";
}

function toErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Surge 风格单行路由测试条：输入域名或 IP，实时展示命中规则、策略链、DNS 解析与耗时。 */
export function RouteTestBar() {
  const { t } = useI18n();
  const [target, setTarget] = useState("");
  const [network, setNetwork] = useState<ProbeNetwork>("tcp");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<RouteMatchResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const cleaned = target.trim();
    if (!cleaned || testing) {
      return;
    }
    setTesting(true);
    setTestError(null);
    try {
      const res = await matchRoute(cleaned, 0, network);
      setResult(res);
    } catch (err) {
      setResult(null);
      setTestError(toErrorMessage(err));
    } finally {
      setTesting(false);
    }
  }

  function handleClear() {
    setResult(null);
    setTestError(null);
  }

  const chainLabel = result
    ? result.chain && result.chain.length > 0
      ? result.chain.join(" → ")
      : result.outbound || "—"
    : "";

  return (
    <section className="glass-card rounded-2xl p-3">
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="flex flex-wrap items-center gap-2"
      >
        <div className="flex items-center gap-1.5 pl-1 text-[11px] font-semibold text-[var(--text-secondary)]">
          <Compass className="h-3.5 w-3.5 text-sky-500" />
          <span className="whitespace-nowrap">{t("rules.routeTestTitle")}</span>
        </div>

        <input
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={t("rules.routeTestPlaceholder")}
          className="glass-input font-mono-num min-w-[180px] flex-1 rounded-xl px-3 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
        />

        {/* 紧凑 TCP/UDP 切换胶囊 */}
        <div className="glass-well inline-flex rounded-xl p-0.5">
          {(["tcp", "udp"] as const).map((proto) => {
            const active = network === proto;
            return (
              <button
                key={proto}
                type="button"
                onClick={() => setNetwork(proto)}
                className={`tactile rounded-lg px-2 py-1 text-[10px] font-semibold uppercase ${
                  active
                    ? "bg-white text-zinc-950 shadow-xs dark:bg-white/16 dark:text-white"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {proto}
              </button>
            );
          })}
        </div>

        <button
          type="submit"
          disabled={testing || !target.trim()}
          className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
        >
          {testing ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Compass className="h-3.5 w-3.5" />
          )}
          <span>{t("rules.routeTestRun")}</span>
        </button>
      </form>

      {/* 行内诊断结果或错误条 */}
      {(result || testError) && (
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--glass-divider)] pt-2.5 text-[11px]">
          {testError ? (
            <div className="flex min-w-0 items-center gap-1.5 text-rose-600 dark:text-rose-400">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              <span className="break-all font-medium">{testError}</span>
            </div>
          ) : result ? (
            <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5">
              {/* 命中规则 */}
              <div className="flex items-center gap-1.5">
                <span className="text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                  {t("rules.routeTestRule")}
                </span>
                <span
                  className={`font-mono-num rounded-full px-2 py-0.5 text-[10px] font-semibold ${resultActionClass(result.action || result.outbound)}`}
                >
                  {result.matchedRule || result.action || "—"}
                </span>
              </div>

              {/* 策略链 */}
              <div className="flex min-w-0 items-center gap-1.5">
                <span className="text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                  {t("rules.routeTestChain")}
                </span>
                <span
                  className="max-w-[320px] truncate font-semibold text-[var(--text-primary)]"
                  title={chainLabel}
                >
                  {chainLabel}
                </span>
              </div>

              {/* DNS 解析结果 */}
              {result.resolvedIps && result.resolvedIps.length > 0 && (
                <div className="flex items-center gap-1.5">
                  <span className="text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                    {t("rules.routeTestDns")}
                  </span>
                  <span
                    className="glass-well font-mono-num rounded-full px-2 py-0.5 text-[10px] text-[var(--text-secondary)]"
                    title={result.resolvedIps.join(", ")}
                  >
                    {result.resolvedIps.slice(0, 2).join(", ")}
                    {result.resolvedIps.length > 2
                      ? ` +${result.resolvedIps.length - 2}`
                      : ""}
                  </span>
                </div>
              )}

              {result.dnsError && (
                <span
                  className="rounded-full bg-amber-500/14 px-2 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300"
                  title={result.dnsError}
                >
                  {t("rules.routeTestDnsErr")}
                </span>
              )}
            </div>
          ) : null}

          <div className="ml-auto flex items-center gap-2">
            {result && (
              <span className="font-mono-num rounded-full bg-[var(--glass-subtle)] px-2 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]">
                {result.elapsedMs} ms
              </span>
            )}
            <button
              type="button"
              onClick={handleClear}
              aria-label={t("common.dismiss")}
              className="rounded-full p-0.5 text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
