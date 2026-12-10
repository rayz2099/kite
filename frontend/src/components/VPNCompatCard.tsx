import { useState, type KeyboardEvent } from "react";
import { ChevronDown, ChevronUp, Plus, ShieldCheck, X } from "lucide-react";
import type { Settings, UpdateSettingsRequest } from "../api/kite";
import { useI18n } from "../i18n";
import { GlassSwitch } from "./GlassSwitch";

interface VPNCompatCardProps {
  settings: Settings;
  busy: boolean;
  onUpdateSettings: (req: UpdateSettingsRequest) => Promise<void>;
}

type ListFieldKey = "vpnExcludeCidrs" | "vpnInternalDomains" | "vpnBypassProcesses";

interface TagListFieldProps {
  label: string;
  hint: string;
  placeholder: string;
  items: string[];
  busy: boolean;
  onChange: (next: string[]) => Promise<void>;
}

// TagListField 复用多值标签录入交互，避免为网段/域名/进程列表重复编写状态与键盘逻辑。
function TagListField({
  label,
  hint,
  placeholder,
  items,
  busy,
  onChange,
}: TagListFieldProps) {
  const [draft, setDraft] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const commitAdd = async () => {
    const val = draft.trim();
    if (!val || busy) return;
    if (items.some((it) => it.toLowerCase() === val.toLowerCase())) {
      setDraft("");
      setErrMsg(null);
      return;
    }
    setErrMsg(null);
    try {
      await onChange([...items, val]);
      setDraft("");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const removeItem = async (target: string) => {
    if (busy) return;
    setErrMsg(null);
    try {
      await onChange(items.filter((it) => it !== target));
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      void commitAdd();
    }
  };

  return (
    <div className="space-y-1.5 py-2.5 first:pt-1 last:pb-1">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12px] font-medium text-[var(--text-primary)]">{label}</span>
        <span className="text-[11px] text-[var(--text-tertiary)]">{items.length}</span>
      </div>
      <p className="text-[11px] leading-relaxed text-[var(--text-secondary)]">{hint}</p>

      <div className="flex items-center gap-1.5 pt-0.5">
        <input
          type="text"
          value={draft}
          disabled={busy}
          placeholder={placeholder}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          aria-label={label}
          className="glass-input flex-1 rounded-xl px-2.5 py-1.5 text-[12px] font-mono"
        />
        <button
          type="button"
          disabled={busy || !draft.trim()}
          onClick={() => void commitAdd()}
          aria-label={`${label} +`}
          className="tactile flex h-7 w-7 shrink-0 items-center justify-center rounded-xl bg-[var(--glass-fill)] text-[var(--text-primary)] hover:bg-[var(--glass-fill-hover)] disabled:opacity-40"
        >
          <Plus className="h-3.5 w-3.5" />
        </button>
      </div>

      {errMsg && <p className="text-[11px] text-rose-500">{errMsg}</p>}

      {items.length > 0 && (
        <div className="flex flex-wrap gap-1.5 pt-1">
          {items.map((item) => (
            <span
              key={item}
              className="inline-flex items-center gap-1 rounded-lg bg-[var(--glass-fill)] px-2 py-0.5 text-[11px] font-mono text-[var(--text-primary)] ring-1 ring-[var(--glass-divider)]"
            >
              <span>{item}</span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void removeItem(item)}
                aria-label={`Remove ${item}`}
                className="rounded p-0.5 text-[var(--text-tertiary)] hover:text-rose-500 disabled:opacity-40"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

// VPNCompatCard 将企业 VPN 兼容开关与折叠的高级定制项收拢在同一卡片内，降低默认认知负担。
export function VPNCompatCard({ settings, busy, onUpdateSettings }: VPNCompatCardProps) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState(false);

  const cidrs = settings.vpnExcludeCidrs ?? [];
  const domains = settings.vpnInternalDomains ?? [];
  const processes = settings.vpnBypassProcesses ?? [];
  const customCount = cidrs.length + domains.length + processes.length;

  const updateList = (key: ListFieldKey) => (next: string[]) =>
    onUpdateSettings({ [key]: next } as UpdateSettingsRequest);

  return (
    <section className="space-y-2">
      <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
        <div className="flex items-start justify-between gap-4 px-4 py-3">
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            <div className="space-y-0.5">
              <div className="text-[13px] font-medium">{t("settings.vpnCompatTitle")}</div>
              <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                {t("settings.vpnCompatDesc")}
              </p>
            </div>
          </div>
          <GlassSwitch
            checked={settings.vpnCompat}
            disabled={busy}
            onChange={(next) => void onUpdateSettings({ vpnCompat: next })}
            label={t("settings.vpnCompatTitle")}
          />
        </div>

        <div>
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="flex w-full items-center justify-between px-4 py-2.5 text-left text-[12px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <span className="flex items-center gap-2">
              <span>{t("settings.vpnCompatAdvanced")}</span>
              {customCount > 0 && (
                <span className="font-mono-num rounded-full bg-[var(--glass-fill)] px-1.5 py-0.5 text-[10px] text-[var(--text-secondary)] ring-1 ring-[var(--glass-divider)]">
                  {customCount}
                </span>
              )}
            </span>
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>

          {expanded && (
            <div className="divide-y divide-[var(--glass-divider)] border-t border-[var(--glass-divider)] px-4 py-2">
              <TagListField
                label={t("settings.vpnExcludeCidrs")}
                hint={t("settings.vpnExcludeCidrsHint")}
                placeholder={t("settings.vpnAddPlaceholder")}
                items={cidrs}
                busy={busy}
                onChange={updateList("vpnExcludeCidrs")}
              />
              <TagListField
                label={t("settings.vpnInternalDomains")}
                hint={t("settings.vpnInternalDomainsHint")}
                placeholder={t("settings.vpnAddPlaceholder")}
                items={domains}
                busy={busy}
                onChange={updateList("vpnInternalDomains")}
              />
              <TagListField
                label={t("settings.vpnBypassProcesses")}
                hint={t("settings.vpnBypassProcessesHint")}
                placeholder={t("settings.vpnAddPlaceholder")}
                items={processes}
                busy={busy}
                onChange={updateList("vpnBypassProcesses")}
              />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
