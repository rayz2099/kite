import { useState, type FormEvent } from "react";
import { Plus, Trash2, X } from "lucide-react";
import type { MITMStatus, Scope } from "../api/kite";
import { addMITMScope, removeMITMScope } from "../api/kite";
import { useI18n } from "../i18n";

interface MITMScopeModalProps {
  scopes: Scope[];
  onUpdated: (next: MITMStatus) => void;
  onClose: () => void;
}

/** 将逗号分隔输入框解析为去空白字符串切片，空时返回 undefined 以匹配 Go omitempty 语义。 */
function splitCommaInput(raw: string): string[] | undefined {
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

/** MITM 解密范围管理弹窗：支持多维度组合规则查看、新增与移除，校验失败直接向用户暴露后端报错。 */
export function MITMScopeModal({
  scopes,
  onUpdated,
  onClose,
}: MITMScopeModalProps) {
  const { t } = useI18n();
  const [scopeId, setScopeId] = useState("");
  const [domains, setDomains] = useState("");
  const [suffixes, setSuffixes] = useState("");
  const [processes, setProcesses] = useState("");
  const [clientIps, setClientIps] = useState("");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  async function handleAdd(e: FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusy(true);
    try {
      const next = await addMITMScope({
        id: scopeId.trim(),
        domain: splitCommaInput(domains),
        domain_suffix: splitCommaInput(suffixes),
        process_name: splitCommaInput(processes),
        client_ip: splitCommaInput(clientIps),
      });
      onUpdated(next);
      setScopeId("");
      setDomains("");
      setSuffixes("");
      setProcesses("");
      setClientIps("");
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRemove(id: string) {
    setFormErr(null);
    setBusy(true);
    try {
      const next = await removeMITMScope(id);
      onUpdated(next);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/35 p-4 backdrop-blur-sm">
      <div className="glass-card flex max-h-[85vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-[var(--glass-border-strong)] p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[var(--glass-divider)] pb-3">
          <div>
            <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
              {t("capture.scopeModalTitle")}
            </h2>
            <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
              {t("capture.scopeModalDesc")}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("common.dismiss")}
            className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-3 max-h-48 space-y-1.5 overflow-y-auto pr-1">
          {scopes.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--glass-divider)] px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">
              {t("capture.scopeEmpty")}
            </div>
          ) : (
            scopes.map((s) => (
              <div
                key={s.id}
                className="flex items-center justify-between gap-3 rounded-xl bg-[var(--glass-subtle)] px-3 py-2 text-[12px]"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">
                    {s.id}
                  </div>
                  <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-[var(--text-secondary)]">
                    {s.domain && s.domain.length > 0 && (
                      <span>domain: {s.domain.join(", ")}</span>
                    )}
                    {s.domain_suffix && s.domain_suffix.length > 0 && (
                      <span>suffix: {s.domain_suffix.join(", ")}</span>
                    )}
                    {s.process_name && s.process_name.length > 0 && (
                      <span>proc: {s.process_name.join(", ")}</span>
                    )}
                    {s.client_ip && s.client_ip.length > 0 && (
                      <span>ip: {s.client_ip.join(", ")}</span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRemove(s.id)}
                  title={t("capture.scopeDelete")}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg px-2 py-1 text-[11px] text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>{t("capture.scopeDelete")}</span>
                </button>
              </div>
            ))
          )}
        </div>

        <form
          onSubmit={(e) => void handleAdd(e)}
          className="mt-4 space-y-2.5 border-t border-[var(--glass-divider)] pt-3"
        >
          {formErr && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[12px] text-rose-600 dark:text-rose-300">
              {formErr}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2.5">
            <label className="col-span-2 block">
              <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">
                {t("capture.scopeId")}
              </span>
              <input
                type="text"
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                placeholder={t("capture.scopeIdPlaceholder")}
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </label>

            <label className="block">
              <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">
                {t("capture.scopeDomains")}
              </span>
              <input
                type="text"
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
                placeholder="api.example.com"
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </label>

            <label className="block">
              <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">
                {t("capture.scopeSuffixes")}
              </span>
              <input
                type="text"
                value={suffixes}
                onChange={(e) => setSuffixes(e.target.value)}
                placeholder=".example.com"
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </label>

            <label className="block">
              <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">
                {t("capture.scopeProcesses")}
              </span>
              <input
                type="text"
                value={processes}
                onChange={(e) => setProcesses(e.target.value)}
                placeholder="^curl$"
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </label>

            <label className="block">
              <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">
                {t("capture.scopeClientIps")}
              </span>
              <input
                type="text"
                value={clientIps}
                onChange={(e) => setClientIps(e.target.value)}
                placeholder="192.168.1.50"
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </label>
          </div>

          <div className="flex justify-end pt-1">
            <button
              type="submit"
              disabled={busy}
              className="tactile inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{t("capture.scopeAdd")}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
