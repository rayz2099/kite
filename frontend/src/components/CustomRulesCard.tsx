import { useState, type FormEvent, type KeyboardEvent } from "react";
import { Check, ChevronDown, Pencil, Plus, Trash2, X } from "lucide-react";
import type { CustomRule, RuleAction, RuleMatchType } from "../api/kite";
import { useI18n, type MessageKey } from "../i18n";
import { GlassSwitch } from "./GlassSwitch";

const MATCH_TYPE_OPTIONS: Array<{
  value: RuleMatchType;
  labelKey: MessageKey;
}> = [
  { value: "domain", labelKey: "rules.matchDomain" },
  { value: "domain_suffix", labelKey: "rules.matchSuffix" },
  { value: "domain_keyword", labelKey: "rules.matchKeyword" },
  { value: "ip_cidr", labelKey: "rules.matchCidr" },
  { value: "process_name", labelKey: "rules.matchProcess" },
];

const ACTION_OPTIONS: Array<{ value: RuleAction; labelKey: MessageKey }> = [
  { value: "proxy", labelKey: "rules.actionProxy" },
  { value: "direct", labelKey: "rules.actionDirect" },
  { value: "reject", labelKey: "rules.actionReject" },
];

function actionPillClass(action: string): string {
  switch (action) {
    case "direct":
      return "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300";
    case "reject":
      return "bg-rose-500/14 text-rose-700 dark:text-rose-300";
    default:
      return "bg-sky-500/14 text-sky-700 dark:text-sky-300";
  }
}

interface CustomRulesCardProps {
  rules: CustomRule[];
  saving: boolean;
  onAdd: (rule: CustomRule) => void;
  onUpdate: (rule: CustomRule) => void;
  onToggle: (id: string, enabled: boolean) => void;
  onDelete: (id: string) => void;
}

// CustomRulesCard 默认使用精确域名匹配并支持行内编辑规则类型、匹配值与动作，减少删除重加的成本。
export function CustomRulesCard({
  rules,
  saving,
  onAdd,
  onUpdate,
  onToggle,
  onDelete,
}: CustomRulesCardProps) {
  const { t } = useI18n();
  const [newMatchType, setNewMatchType] = useState<RuleMatchType>("domain");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<RuleAction>("proxy");

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editMatchType, setEditMatchType] = useState<RuleMatchType>("domain");
  const [editValue, setEditValue] = useState("");
  const [editAction, setEditAction] = useState<RuleAction>("proxy");

  const matchTypeLabel = (mt: string): string => {
    const opt = MATCH_TYPE_OPTIONS.find((o) => o.value === mt);
    return opt ? t(opt.labelKey) : mt;
  };

  const actionLabel = (act: string): string => {
    const opt = ACTION_OPTIONS.find((o) => o.value === act);
    return opt ? t(opt.labelKey) : act;
  };

  function handleAdd(e: FormEvent) {
    e.preventDefault();
    const val = newRuleValue.trim();
    if (!val || saving) {
      return;
    }
    const id = `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    onAdd({
      id,
      enabled: true,
      matchType: newMatchType,
      value: val,
      action: newRuleAction,
    });
    setNewRuleValue("");
  }

  function startEdit(rule: CustomRule) {
    setEditingId(rule.id);
    setEditMatchType(rule.matchType as RuleMatchType);
    setEditValue(rule.value);
    setEditAction(rule.action as RuleAction);
  }

  function cancelEdit() {
    setEditingId(null);
    setEditValue("");
  }

  function commitEdit(original: CustomRule) {
    const val = editValue.trim();
    if (!val || saving) {
      return;
    }
    onUpdate({
      ...original,
      matchType: editMatchType,
      value: val,
      action: editAction,
    });
    setEditingId(null);
    setEditValue("");
  }

  function handleEditKeyDown(
    e: KeyboardEvent<HTMLInputElement>,
    original: CustomRule,
  ) {
    if (e.key === "Enter") {
      e.preventDefault();
      commitEdit(original);
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancelEdit();
    }
  }

  return (
    <section className="space-y-2">
      <h2 className="meta-label px-1">{t("rules.customTitle")}</h2>
      <div className="glass-card overflow-hidden rounded-2xl">
        <form
          onSubmit={handleAdd}
          className="flex flex-wrap items-center gap-2 border-b border-[var(--glass-divider)] p-3"
        >
          <div className="relative inline-flex items-center">
            <select
              value={newMatchType}
              onChange={(e) => setNewMatchType(e.target.value as RuleMatchType)}
              className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
            >
              {MATCH_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {t(opt.labelKey)}
                </option>
              ))}
            </select>
            <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
          </div>

          <input
            type="text"
            value={newRuleValue}
            onChange={(e) => setNewRuleValue(e.target.value)}
            placeholder={t("rules.valuePlaceholder")}
            className="glass-input font-mono-num min-w-[160px] flex-1 rounded-xl px-3 py-1.5 text-[12px] placeholder:text-[var(--text-muted)]"
          />

          <div className="relative inline-flex items-center">
            <select
              value={newRuleAction}
              onChange={(e) => setNewRuleAction(e.target.value as RuleAction)}
              className="glass-input cursor-pointer appearance-none rounded-xl py-1.5 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
            >
              {ACTION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {t(opt.labelKey)}
                </option>
              ))}
            </select>
            <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
          </div>

          <button
            type="submit"
            disabled={saving || !newRuleValue.trim()}
            className="tactile inline-flex items-center gap-1 rounded-full bg-zinc-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-zinc-800 disabled:opacity-45 dark:bg-white dark:text-zinc-950 dark:hover:bg-zinc-200"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t("rules.add")}</span>
          </button>
        </form>

        {rules.length === 0 ? (
          <div className="py-8 text-center text-[12px] text-[var(--text-muted)]">
            {t("rules.emptyCustom")}
          </div>
        ) : (
          <div className="divide-y divide-[var(--glass-divider)]">
            {rules.map((rule) => {
              const isEditing = editingId === rule.id;
              if (isEditing) {
                return (
                  <div
                    key={rule.id}
                    className="flex flex-wrap items-center gap-2 bg-[var(--glass-fill)]/50 px-3 py-2"
                  >
                    <div className="relative inline-flex items-center">
                      <select
                        value={editMatchType}
                        onChange={(e) =>
                          setEditMatchType(e.target.value as RuleMatchType)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {MATCH_TYPE_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <input
                      type="text"
                      value={editValue}
                      autoFocus
                      onChange={(e) => setEditValue(e.target.value)}
                      onKeyDown={(e) => handleEditKeyDown(e, rule)}
                      placeholder={t("rules.valuePlaceholder")}
                      className="glass-input font-mono-num min-w-[160px] flex-1 rounded-xl px-2.5 py-1 text-[12px]"
                    />

                    <div className="relative inline-flex items-center">
                      <select
                        value={editAction}
                        onChange={(e) =>
                          setEditAction(e.target.value as RuleAction)
                        }
                        className="glass-input cursor-pointer appearance-none rounded-xl py-1 pl-2.5 pr-7 text-[11px] font-semibold text-[var(--text-primary)]"
                      >
                        {ACTION_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {t(opt.labelKey)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        disabled={saving || !editValue.trim()}
                        onClick={() => commitEdit(rule)}
                        title={t("common.save")}
                        aria-label={t("common.save")}
                        className="tactile flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500 text-white hover:bg-emerald-600 disabled:opacity-45"
                      >
                        <Check className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={saving}
                        onClick={cancelEdit}
                        title={t("common.cancel")}
                        aria-label={t("common.cancel")}
                        className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:opacity-45"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                );
              }

              return (
                <div
                  key={rule.id}
                  className="flex items-center justify-between gap-3 px-4 py-2.5"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="glass-well shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]">
                      {matchTypeLabel(rule.matchType)}
                    </span>
                    <code
                      className={`selectable font-mono-num truncate text-[12px] font-medium ${
                        rule.enabled
                          ? "text-[var(--text-primary)]"
                          : "text-[var(--text-muted)] line-through"
                      }`}
                    >
                      {rule.value}
                    </code>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold ${actionPillClass(rule.action)}`}
                    >
                      {actionLabel(rule.action)}
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <GlassSwitch
                      checked={rule.enabled}
                      disabled={saving}
                      label={rule.value}
                      onChange={(next) => onToggle(rule.id, next)}
                    />
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => startEdit(rule)}
                      title={t("rules.edit")}
                      aria-label={t("rules.edit")}
                      className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:opacity-45"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => onDelete(rule.id)}
                      title={t("rules.delete")}
                      aria-label={t("rules.delete")}
                      className="tactile glass-pill flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-muted)] hover:text-rose-600 disabled:opacity-45 dark:hover:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
