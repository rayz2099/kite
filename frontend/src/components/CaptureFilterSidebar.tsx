import { useEffect, useMemo, useRef, useState } from "react";
import {
  AppWindow,
  Cpu,
  Globe,
  MessageSquare,
  Search,
  Smartphone,
  Terminal,
  X,
} from "lucide-react";
import type { CaptureFilter, CaptureGroups, GroupCount } from "../api/kite";
import { getMITMProcessIcons } from "../api/kite";
import { useI18n } from "../i18n";

type FilterDimension = "process" | "domain" | "device";

interface CaptureFilterSidebarProps {
  total: number;
  groups: CaptureGroups;
  filter: CaptureFilter;
  onSelectFilter: (next: CaptureFilter) => void;
}

/** 模糊匹配：先判子串包含，再按字符顺序做轻量模糊匹配（如 "gch" 命中 "Google Chrome Helper"）。 */
function fuzzyMatch(target: string, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) {
    return true;
  }
  const lower = target.toLowerCase();
  if (lower.includes(q)) {
    return true;
  }
  let qi = 0;
  for (let i = 0; i < lower.length && qi < q.length; i += 1) {
    if (lower[i] === q[qi]) {
      qi += 1;
    }
  }
  return qi === q.length;
}

/** 按进程特征返回带主题底色的图标徽章，便于在长列表里一眼区分浏览器、聊天、命令行与系统进程。 */
function renderDimensionIcon(dim: FilterDimension, name: string) {
  if (dim === "domain") {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-violet-500/15 text-violet-600 dark:text-violet-300">
        <Globe className="h-3 w-3" />
      </span>
    );
  }
  if (dim === "device") {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-emerald-500/15 text-emerald-600 dark:text-emerald-300">
        <Smartphone className="h-3 w-3" />
      </span>
    );
  }

  const lower = name.toLowerCase();
  if (
    lower.includes("chrome") ||
    lower.includes("safari") ||
    lower.includes("firefox") ||
    lower.includes("arc") ||
    lower.includes("edge")
  ) {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-sky-500/15 text-sky-600 dark:text-sky-300">
        <Globe className="h-3 w-3" />
      </span>
    );
  }
  if (
    lower.includes("wechat") ||
    lower.includes("feishu") ||
    lower.includes("lark") ||
    lower.includes("slack") ||
    lower.includes("discord") ||
    lower.includes("telegram")
  ) {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-emerald-500/15 text-emerald-600 dark:text-emerald-300">
        <MessageSquare className="h-3 w-3" />
      </span>
    );
  }
  if (
    lower.includes("curl") ||
    lower.includes("agy") ||
    lower.includes("gemini") ||
    lower.includes("claude") ||
    lower.includes("node") ||
    lower.includes("python") ||
    lower.includes("xcode") ||
    lower.includes("code") ||
    lower.includes("git")
  ) {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-indigo-500/15 text-indigo-600 dark:text-indigo-300">
        <Terminal className="h-3 w-3" />
      </span>
    );
  }
  if (
    lower.includes("apsd") ||
    lower.includes("discover") ||
    lower.includes("nsurl") ||
    lower.includes("trustd") ||
    lower.includes("mds")
  ) {
    return (
      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-amber-500/15 text-amber-600 dark:text-amber-300">
        <Cpu className="h-3 w-3" />
      </span>
    );
  }
  return (
    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-slate-500/15 text-slate-600 dark:text-slate-300">
      <AppWindow className="h-3 w-3" />
    </span>
  );
}

/** 可折叠的抓包筛选侧栏：支持通过下拉框切换进程（默认）/域名/设备，并提供图标徽章、超长缩略与模糊过滤。 */
export function CaptureFilterSidebar({
  total,
  groups,
  filter,
  onSelectFilter,
}: CaptureFilterSidebarProps) {
  const { t } = useI18n();
  const [dimension, setDimension] = useState<FilterDimension>("process");
  const [query, setQuery] = useState("");
  const [icons, setIcons] = useState<Record<string, string>>({});
  const requestedRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const missing: Record<string, string> = {};
    for (const proc of groups.processes) {
      if (!proc.name) {
        continue;
      }
      const key = `${proc.name}|${proc.path ?? ""}`;
      if (requestedRef.current.has(key)) {
        continue;
      }
      requestedRef.current.add(key);
      missing[proc.name] = proc.path ?? "";
    }
    if (Object.keys(missing).length === 0) {
      return;
    }
    let active = true;
    void getMITMProcessIcons(missing)
      .then((resolved) => {
        if (!active || !resolved || Object.keys(resolved).length === 0) {
          return;
        }
        setIcons((prev) => ({ ...prev, ...resolved }));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [groups.processes]);

  const rawItems: GroupCount[] = useMemo(() => {
    if (dimension === "domain") {
      return groups.domains;
    }
    if (dimension === "device") {
      return groups.devices;
    }
    return groups.processes;
  }, [dimension, groups]);

  const filteredItems = useMemo(
    () => rawItems.filter((item) => fuzzyMatch(item.name, query)),
    [rawItems, query],
  );

  const activeName =
    dimension === "process"
      ? filter.process
      : dimension === "domain"
        ? filter.domain
        : filter.clientIp;

  function handleSelectItem(name: string) {
    const toggleOff = activeName === name;
    if (dimension === "process") {
      onSelectFilter({
        limit: filter.limit,
        process: toggleOff ? undefined : name,
      });
      return;
    }
    if (dimension === "domain") {
      onSelectFilter({
        limit: filter.limit,
        domain: toggleOff ? undefined : name,
      });
      return;
    }
    onSelectFilter({
      limit: filter.limit,
      clientIp: toggleOff ? undefined : name,
    });
  }

  return (
    <aside className="flex w-[216px] shrink-0 flex-col border-r border-[var(--glass-divider)] p-2 text-[12px]">
      {/* 维度切换下拉框 + 模糊搜索框 */}
      <div className="shrink-0 space-y-1.5 pb-2">
        <select
          value={dimension}
          onChange={(e) => setDimension(e.target.value as FilterDimension)}
          className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)] outline-none focus:border-sky-500/60"
        >
          <option value="process">{t("capture.treeProcesses")}</option>
          <option value="domain">{t("capture.treeDomains")}</option>
          <option value="device">{t("capture.treeDevices")}</option>
        </select>

        <div className="relative">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-[var(--text-muted)]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("capture.searchPlaceholder")}
            className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] py-1 pl-6 pr-6 text-[11px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              className="absolute right-1.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>

      {/* 分组列表（染色图标 + 截断命名 + 计数徽章） */}
      <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto pr-0.5">
        <button
          type="button"
          onClick={() => onSelectFilter({ limit: filter.limit })}
          className={`flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1 text-left font-medium ${
            !filter.process && !filter.clientIp && !filter.domain
              ? "glass-pill text-[var(--text-primary)]"
              : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)]"
          }`}
        >
          <span className="truncate text-[11.5px]">{t("capture.treeAll")}</span>
          <span className="shrink-0 rounded-full bg-[var(--glass-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
            {total}
          </span>
        </button>

        {filteredItems.map((item) => {
          const active = activeName === item.name;
          return (
            <button
              key={item.name}
              type="button"
              title={item.name}
              onClick={() => handleSelectItem(item.name)}
              className={`flex w-full items-center gap-2 rounded-lg px-1.5 py-1 text-left transition-colors ${
                active
                  ? "glass-pill text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:bg-[var(--glass-subtle)]"
              }`}
            >
              {dimension === "process" && icons[item.name] ? (
                <img
                  src={icons[item.name]}
                  alt=""
                  className="h-5 w-5 shrink-0 rounded-[5px] object-contain"
                />
              ) : (
                renderDimensionIcon(dimension, item.name)
              )}
              <span className="min-w-0 flex-1 truncate font-mono text-[11px]">
                {item.name}
              </span>
              <span className="shrink-0 rounded-full bg-[var(--glass-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
                {item.count}
              </span>
            </button>
          );
        })}
      </div>
    </aside>
  );
}
