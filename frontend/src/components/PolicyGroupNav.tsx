import type { PolicyGroup } from "../api/kite";
import { useI18n } from "../i18n";

interface PolicyGroupNavProps {
  groups: PolicyGroup[];
  activeGroupTag?: string;
  onJump: (tag: string) => void;
}

/** 策略组快速跳转毛玻璃胶囊栏，便于在大规模订阅下直达目标分组。 */
export function PolicyGroupNav({
  groups,
  activeGroupTag,
  onJump,
}: PolicyGroupNavProps) {
  const { t } = useI18n();

  if (groups.length === 0) {
    return null;
  }

  return (
    <nav
      aria-label={t("policies.groupNavAria")}
      className="flex items-center gap-1.5 overflow-x-auto pb-1"
    >
      {groups.map((group) => {
        const active = activeGroupTag === group.tag;
        return (
          <button
            key={group.tag}
            type="button"
            onClick={() => onJump(group.tag)}
            className={`tactile shrink-0 rounded-full px-3 py-1 text-[12px] font-medium ${
              active
                ? "bg-zinc-900 text-white shadow-xs dark:bg-white dark:text-zinc-950"
                : "glass-pill text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <span>{group.tag}</span>
            <span
              className={`font-mono-num ml-1.5 text-[11px] ${
                active
                  ? "text-white/70 dark:text-zinc-950/60"
                  : "text-[var(--text-muted)]"
              }`}
            >
              {group.all.length}
            </span>
          </button>
        );
      })}
    </nav>
  );
}
