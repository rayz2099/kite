import { Check, Gauge, Loader2 } from "lucide-react";
import type { PolicyGroup } from "../api/kite";
import { formatPolicyGroupType, useI18n } from "../i18n";

interface PolicyGroupCardProps {
  group: PolicyGroup;
  visibleOutbounds: string[];
  latencies: Record<string, number>;
  testingGroup: boolean;
  testingOutbounds: Record<string, boolean>;
  selectingKey: string | null;
  onSelectOutbound: (groupTag: string, outbound: string) => void;
  onTestGroup: (groupTag: string) => void;
  onTestOutbound: (outbound: string) => void;
}

/** 按延迟阈值返回语义色，便于快速辨识可用节点与高延迟节点。 */
function formatLatencyBadge(
  ms: number | undefined,
  timeoutLabel: string,
): {
  text: string;
  className: string;
} {
  if (ms === undefined || ms === null) {
    return {
      text: "—",
      className: "text-[var(--text-muted)]",
    };
  }
  if (ms <= 0) {
    return {
      text: timeoutLabel,
      className: "text-rose-600 dark:text-rose-400",
    };
  }
  if (ms < 150) {
    return {
      text: `${ms} ms`,
      className: "text-emerald-600 dark:text-emerald-400",
    };
  }
  if (ms < 400) {
    return {
      text: `${ms} ms`,
      className: "text-amber-600 dark:text-amber-400",
    };
  }
  return {
    text: `${ms} ms`,
    className: "text-rose-600 dark:text-rose-400",
  };
}

/** 单个策略组毛玻璃卡片，展示选中节点、类型胶囊、组级测速与紧凑节点网格。 */
export function PolicyGroupCard({
  group,
  visibleOutbounds,
  latencies,
  testingGroup,
  testingOutbounds,
  selectingKey,
  onSelectOutbound,
  onTestGroup,
  onTestOutbound,
}: PolicyGroupCardProps) {
  const { t } = useI18n();

  return (
    <section
      id={`policy-group-${encodeURIComponent(group.tag)}`}
      className="glass-card rounded-2xl p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <h3 className="truncate text-[14px] font-semibold tracking-tight text-[var(--text-primary)]">
            {group.tag}
          </h3>
          <span className="glass-well font-mono-num rounded-full px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
            {formatPolicyGroupType(group.type, t)}
          </span>
          {group.now && (
            <span className="hidden truncate rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 sm:inline-block dark:bg-emerald-500/18 dark:text-emerald-300">
              {group.now}
            </span>
          )}
        </div>

        <button
          type="button"
          disabled={testingGroup}
          onClick={() => onTestGroup(group.tag)}
          title={t("policies.urlTest")}
          className="tactile glass-pill inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
        >
          {testingGroup ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Gauge className="h-3.5 w-3.5" />
          )}
          <span>{t("policies.urlTest")}</span>
        </button>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
        {visibleOutbounds.map((outbound) => {
          const isSelected = group.now === outbound;
          const isSelecting = selectingKey === `${group.tag}::${outbound}`;
          const isTestingNode = Boolean(testingOutbounds[outbound]);
          const latencyMs = latencies[outbound] ?? group.latencies?.[outbound];
          const badge = formatLatencyBadge(latencyMs, t("policies.timeout"));

          return (
            <div
              key={outbound}
              role="button"
              tabIndex={0}
              onClick={() => onSelectOutbound(group.tag, outbound)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onSelectOutbound(group.tag, outbound);
                }
              }}
              className={`tactile group relative flex cursor-pointer flex-col justify-between rounded-xl border px-3 py-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 ${
                isSelected
                  ? "border-emerald-500/50 bg-emerald-500/10 dark:border-emerald-400/45 dark:bg-emerald-500/14"
                  : "border-[var(--glass-border)] bg-[var(--glass-subtle)] hover:border-[var(--glass-border-strong)] hover:bg-[var(--glass-subtle-hover)]"
              }`}
            >
              <div className="flex items-start justify-between gap-1.5">
                <span
                  className="line-clamp-1 text-[12px] font-medium text-[var(--text-primary)]"
                  title={outbound}
                >
                  {outbound}
                </span>
                {isSelecting ? (
                  <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-[var(--text-muted)]" />
                ) : isSelected ? (
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-emerald-500 text-white">
                    <Check className="h-2.5 w-2.5 stroke-[2.6]" />
                  </span>
                ) : null}
              </div>

              <div className="mt-2 flex items-center justify-between gap-1">
                <span
                  className={`font-mono-num text-[11px] font-medium ${badge.className}`}
                >
                  {isTestingNode ? t("policies.testing") : badge.text}
                </span>
                <button
                  type="button"
                  title={t("policies.testNodeTitle", { name: outbound })}
                  aria-label={t("policies.testNodeTitle", { name: outbound })}
                  disabled={isTestingNode}
                  onClick={(e) => {
                    e.stopPropagation();
                    onTestOutbound(outbound);
                  }}
                  className="rounded-full p-1 text-[var(--text-muted)] opacity-0 transition-opacity hover:bg-[var(--glass-pill)] hover:text-[var(--text-primary)] group-hover:opacity-100 disabled:opacity-40"
                >
                  {isTestingNode ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Gauge className="h-3 w-3" />
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
