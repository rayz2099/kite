interface GlassSwitchProps {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: (next: boolean) => void;
}

/** 苹果风格触觉开关，统一总览与设置页的交互手感和无障碍语义。 */
export function GlassSwitch({
  checked,
  disabled = false,
  label,
  onChange,
}: GlassSwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`tactile relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
        checked
          ? "border-emerald-500/80 bg-emerald-500 shadow-[inset_0_1px_1px_rgba(255,255,255,0.28)]"
          : "border-black/10 bg-black/10 dark:border-white/12 dark:bg-white/12"
      }`}
    >
      <span
        className={`inline-block h-[16px] w-[16px] rounded-full bg-white shadow-[0_1px_3px_rgba(0,0,0,0.22)] transition-transform duration-150 ease-out ${
          checked ? "translate-x-[18px]" : "translate-x-[2px]"
        }`}
      />
    </button>
  );
}
