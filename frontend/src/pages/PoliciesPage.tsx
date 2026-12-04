import { useMemo, useState } from "react";
import { Gauge, GitFork, Loader2, Search, X } from "lucide-react";
import type { PolicyGroup } from "../api/kite";
import { PolicyGroupCard } from "../components/PolicyGroupCard";
import { PolicyGroupNav } from "../components/PolicyGroupNav";
import { useI18n } from "../i18n";

interface PoliciesPageProps {
  groups: PolicyGroup[];
  latencies: Record<string, number>;
  testingGroups: Record<string, boolean>;
  testingOutbounds: Record<string, boolean>;
  testingAll: boolean;
  selectingKey: string | null;
  onSelectOutbound: (groupTag: string, outbound: string) => void;
  onTestGroup: (groupTag: string) => void;
  onTestOutbound: (outbound: string) => void;
  onTestAll: () => void;
}

/** 策略页：毛玻璃搜索栏、全量测速胶囊、分组锚点与紧凑节点网格。 */
export function PoliciesPage({
  groups,
  latencies,
  testingGroups,
  testingOutbounds,
  testingAll,
  selectingKey,
  onSelectOutbound,
  onTestGroup,
  onTestOutbound,
  onTestAll,
}: PoliciesPageProps) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [activeNavTag, setActiveNavTag] = useState<string | undefined>(
    groups[0]?.tag,
  );

  const normalizedQuery = query.trim().toLowerCase();

  const filteredGroups = useMemo(() => {
    if (!normalizedQuery) {
      return groups.map((group) => ({ group, outbounds: group.all }));
    }
    return groups
      .map((group) => {
        const tagMatches = group.tag.toLowerCase().includes(normalizedQuery);
        const matchedOutbounds = tagMatches
          ? group.all
          : group.all.filter((name) =>
              name.toLowerCase().includes(normalizedQuery),
            );
        return { group, outbounds: matchedOutbounds };
      })
      .filter((entry) => entry.outbounds.length > 0);
  }, [groups, normalizedQuery]);

  const reachableStats = useMemo(() => {
    const uniqueNodes = new Set<string>();
    let reachable = 0;

    for (const group of groups) {
      for (const name of group.all) {
        if (uniqueNodes.has(name)) {
          continue;
        }
        uniqueNodes.add(name);
        const ms = latencies[name] ?? group.latencies?.[name];
        if (ms !== undefined && ms !== null && ms > 0) {
          reachable += 1;
        }
      }
    }

    return {
      total: uniqueNodes.size,
      reachable,
    };
  }, [groups, latencies]);

  function handleJump(tag: string) {
    setActiveNavTag(tag);
    const el = document.getElementById(
      `policy-group-${encodeURIComponent(tag)}`,
    );
    el?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="space-y-4">
      <header className="flex items-center justify-between gap-3">
        <h1 className="page-title">{t("policies.title")}</h1>

        <div className="flex items-center gap-2">
          <div className="glass-pill font-mono-num rounded-full px-3 py-1 text-[11px] text-[var(--text-secondary)]">
            <span>{t("policies.reachable")} </span>
            <span className="font-semibold text-[var(--text-primary)]">
              {reachableStats.reachable}
            </span>
            <span>/{reachableStats.total}</span>
          </div>

          <button
            type="button"
            disabled={testingAll || groups.length === 0}
            onClick={onTestAll}
            className="tactile inline-flex items-center gap-1.5 rounded-full bg-zinc-900 px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
          >
            {testingAll ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Gauge className="h-3.5 w-3.5" />
            )}
            <span>{t("policies.testAll")}</span>
          </button>
        </div>
      </header>

      <div className="relative">
        <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t("policies.searchPlaceholder")}
          className="glass-input w-full rounded-xl py-2 pl-9 pr-9 text-[12px] placeholder:text-[var(--text-muted)]"
        />
        {query && (
          <button
            type="button"
            aria-label={t("common.clear")}
            title={t("common.clear")}
            onClick={() => setQuery("")}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      <PolicyGroupNav
        groups={filteredGroups.map((item) => item.group)}
        activeGroupTag={activeNavTag}
        onJump={handleJump}
      />

      {filteredGroups.length === 0 ? (
        <div className="glass-card flex flex-col items-center justify-center gap-2 rounded-2xl py-12 text-center">
          <GitFork className="h-6 w-6 text-[var(--text-muted)]" />
          <p className="text-[13px] font-medium text-[var(--text-secondary)]">
            {groups.length === 0
              ? t("policies.emptyTitle")
              : t("policies.noMatchTitle")}
          </p>
        </div>
      ) : (
        <div className="space-y-3.5">
          {filteredGroups.map(({ group, outbounds }) => (
            <PolicyGroupCard
              key={group.tag}
              group={group}
              visibleOutbounds={outbounds}
              latencies={latencies}
              testingGroup={Boolean(testingGroups[group.tag])}
              testingOutbounds={testingOutbounds}
              selectingKey={selectingKey}
              onSelectOutbound={onSelectOutbound}
              onTestGroup={onTestGroup}
              onTestOutbound={onTestOutbound}
            />
          ))}
        </div>
      )}
    </div>
  );
}
