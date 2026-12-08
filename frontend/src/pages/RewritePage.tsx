import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Check,
  Pencil,
  PencilLine,
  Plus,
  Trash2,
  X,
} from "lucide-react";
import type { CoreStatus, MITMStatus, RewriteRule } from "../api/kite";
import {
  addMITMRewrite,
  getMITMStatus,
  removeMITMRewrite,
  toggleMITMRewrite,
  updateMITMRewrite,
} from "../api/kite";
import { GlassSwitch } from "../components/GlassSwitch";
import { useI18n } from "../i18n";

interface RewritePageProps {
  core: CoreStatus;
  onError: (msg: string) => void;
}

type RewriteKind = "redirect" | "reject" | "header" | "mock" | "body";

function parseKVLines(raw: string): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const idx = line.indexOf("=");
    if (idx <= 0) {
      continue;
    }
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key) {
      out[key] = val;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function formatKVLines(map?: Record<string, string>): string {
  if (!map) {
    return "";
  }
  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

function badgeClass(type: string): string {
  switch (type) {
    case "redirect":
      return "bg-sky-500/15 text-sky-600 dark:text-sky-300";
    case "reject":
    case "block":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-300";
    case "mock":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300";
    case "body":
      return "bg-violet-500/15 text-violet-600 dark:text-violet-300";
    default:
      return "bg-amber-500/15 text-amber-600 dark:text-amber-300";
  }
}

function summarizeRule(rule: RewriteRule): string {
  if (rule.type === "redirect") {
    return `${rule.status || 302} → ${rule.target ?? ""}`;
  }
  if (rule.type === "reject" || rule.type === "block") {
    return `${rule.status || 403}`;
  }
  if (rule.type === "mock") {
    return `${rule.status || 200} · ${(rule.mockBody ?? "").slice(0, 36)}`;
  }
  if (rule.type === "body") {
    return `/${rule.bodyPattern ?? ""}/ → ${rule.bodyReplacement ?? ""}`;
  }
  const reqN = Object.keys(rule.requestSet ?? {}).length;
  const respN = Object.keys(rule.responseSet ?? {}).length;
  return `req:${reqN} resp:${respN}`;
}

/** Surge HTTP -> Rewrite 极简规则工作台：支持重定向、拒绝、Header 修改、本地 Mock 与响应体正则替换。 */
export function RewritePage({ core, onError }: RewritePageProps) {
  const { t } = useI18n();
  const [status, setStatus] = useState<MITMStatus | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [kind, setKind] = useState<RewriteKind>("redirect");
  const [urlRegex, setUrlRegex] = useState("");
  const [target, setTarget] = useState("");
  const [statusCode, setStatusCode] = useState("");
  const [reqHeaders, setReqHeaders] = useState("");
  const [respHeaders, setRespHeaders] = useState("");
  const [bodyPattern, setBodyPattern] = useState("");
  const [bodyReplacement, setBodyReplacement] = useState("");
  const [mockBody, setMockBody] = useState("");

  const refresh = useCallback(async () => {
    try {
      setStatus(await getMITMStatus());
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }, [onError]);

  useEffect(() => {
    void refresh();
  }, [refresh, core.running]);

  function openNewForm() {
    setEditingId(null);
    setFormErr(null);
    setName("");
    setKind("redirect");
    setUrlRegex("");
    setTarget("");
    setStatusCode("");
    setReqHeaders("");
    setRespHeaders("");
    setBodyPattern("");
    setBodyReplacement("");
    setMockBody("");
    setFormOpen(true);
  }

  function openEditForm(r: RewriteRule) {
    setEditingId(r.id);
    setFormErr(null);
    setName(r.name);
    setKind((r.type as RewriteKind) || "redirect");
    setUrlRegex(r.urlRegex);
    setTarget(r.target ?? "");
    setStatusCode(r.status ? String(r.status) : "");
    setReqHeaders(formatKVLines(r.requestSet));
    setRespHeaders(formatKVLines(r.responseSet));
    setBodyPattern(r.bodyPattern ?? "");
    setBodyReplacement(r.bodyReplacement ?? "");
    setMockBody(r.mockBody ?? "");
    setFormOpen(true);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setFormErr(null);
    const id = editingId || `rw-${Date.now()}`;
    const parsedStatus = statusCode.trim() ? Number(statusCode.trim()) : 0;
    const payload: RewriteRule = {
      id,
      name: name.trim() || id,
      enabled: true,
      type: kind,
      urlRegex: urlRegex.trim(),
      status: Number.isFinite(parsedStatus) ? parsedStatus : 0,
      target: target.trim() || undefined,
      requestSet: parseKVLines(reqHeaders),
      responseSet: parseKVLines(respHeaders),
      bodyPattern: bodyPattern.trim() || undefined,
      bodyReplacement: bodyReplacement || undefined,
      mockBody: mockBody || undefined,
    };
    setBusyId(id);
    try {
      const next = editingId
        ? await updateMITMRewrite(payload)
        : await addMITMRewrite(payload);
      setStatus(next);
      setFormOpen(false);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggle(r: RewriteRule, nextVal: boolean) {
    setBusyId(r.id);
    try {
      setStatus(await toggleMITMRewrite(r.id, nextVal));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(id: string) {
    setBusyId(id);
    try {
      setStatus(await removeMITMRewrite(id));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  const rewrites = status?.rewrites ?? [];

  return (
    <div className="mx-auto max-w-4xl space-y-3.5">
      {/* 顶栏 */}
      <section className="glass-card flex items-center justify-between gap-3 rounded-2xl px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-violet-500/15 text-violet-500">
            <PencilLine className="h-4 w-4" />
          </div>
          <span className="text-[14px] font-semibold text-[var(--text-primary)]">
            {t("rewrite.title")}
          </span>
          <span className="rounded-full bg-[var(--glass-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
            {rewrites.length}
          </span>
          {!core.running && (
            <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-600 dark:text-amber-300">
              {t("capture.coreOffline")}
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={() => (formOpen ? setFormOpen(false) : openNewForm())}
          className="tactile inline-flex h-8 w-8 items-center justify-center rounded-xl bg-sky-500 text-white hover:bg-sky-600"
        >
          {formOpen ? <X className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
        </button>
      </section>

      {/* 新增 / 编辑内联表单 */}
      {formOpen && (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="glass-card space-y-2.5 rounded-2xl p-4"
        >
          {formErr && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[12px] text-rose-600 dark:text-rose-300">
              {formErr}
            </div>
          )}

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("rewrite.name")}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as RewriteKind)}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            >
              <option value="redirect">{t("rewrite.typeRedirect")}</option>
              <option value="reject">{t("rewrite.typeReject")}</option>
              <option value="header">{t("rewrite.typeHeader")}</option>
              <option value="mock">{t("rewrite.typeMock")}</option>
              <option value="body">{t("rewrite.typeBody")}</option>
            </select>
            <input
              type="text"
              value={urlRegex}
              onChange={(e) => setUrlRegex(e.target.value)}
              placeholder="^https://api\\.example\\.com/(.*)$"
              className="sm:col-span-2 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
          </div>

          {kind === "redirect" && (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://new.example.com/$1"
                className="sm:col-span-3 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={statusCode}
                onChange={(e) => setStatusCode(e.target.value)}
                placeholder="302 / 307"
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </div>
          )}

          {kind === "reject" && (
            <input
              type="text"
              value={statusCode}
              onChange={(e) => setStatusCode(e.target.value)}
              placeholder="403 / 404"
              className="w-32 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
          )}

          {kind === "header" && (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <textarea
                rows={2}
                value={reqHeaders}
                onChange={(e) => setReqHeaders(e.target.value)}
                placeholder={t("rewrite.reqHeaders")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] p-2 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <textarea
                rows={2}
                value={respHeaders}
                onChange={(e) => setRespHeaders(e.target.value)}
                placeholder={t("rewrite.respHeaders")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] p-2 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </div>
          )}

          {kind === "mock" && (
            <div className="space-y-2">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
                <input
                  type="text"
                  value={statusCode}
                  onChange={(e) => setStatusCode(e.target.value)}
                  placeholder="200"
                  className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
                />
                <input
                  type="text"
                  value={respHeaders}
                  onChange={(e) => setRespHeaders(e.target.value)}
                  placeholder="Content-Type=application/json"
                  className="sm:col-span-3 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
                />
              </div>
              <textarea
                rows={3}
                value={mockBody}
                onChange={(e) => setMockBody(e.target.value)}
                placeholder='{"ok":true}'
                className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] p-2 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </div>
          )}

          {kind === "body" && (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <input
                type="text"
                value={bodyPattern}
                onChange={(e) => setBodyPattern(e.target.value)}
                placeholder={t("rewrite.bodyPattern")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={bodyReplacement}
                onChange={(e) => setBodyReplacement(e.target.value)}
                placeholder={t("rewrite.bodyReplacement")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
            </div>
          )}

          <div className="flex justify-end gap-2">
            <button
              type="submit"
              disabled={busyId !== null}
              className="tactile inline-flex h-8 w-8 items-center justify-center rounded-xl bg-emerald-500 text-white hover:bg-emerald-600 disabled:opacity-45"
            >
              <Check className="h-4 w-4" />
            </button>
          </div>
        </form>
      )}

      {/* 规则列表 */}
      <section className="glass-card divide-y divide-[var(--glass-divider)] overflow-hidden rounded-2xl">
        {rewrites.length === 0 ? (
          <div className="py-10 text-center text-[12px] text-[var(--text-muted)]">
            {t("rewrite.empty")}
          </div>
        ) : (
          rewrites.map((r) => (
            <div
              key={r.id}
              className="flex items-center justify-between gap-3 px-4 py-2.5 text-[12px]"
            >
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <GlassSwitch
                  checked={r.enabled}
                  disabled={busyId === r.id}
                  label={r.name}
                  onChange={(next) => void handleToggle(r, next)}
                />
                <span
                  className={`shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[10.5px] font-semibold uppercase ${badgeClass(r.type)}`}
                >
                  {r.type}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-medium text-[var(--text-primary)]">
                      {r.name}
                    </span>
                    <span className="truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {summarizeRule(r)}
                    </span>
                  </div>
                  <div
                    title={r.urlRegex}
                    className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                  >
                    {r.urlRegex}
                  </div>
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  onClick={() => openEditForm(r)}
                  className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
                >
                  <Pencil className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  disabled={busyId === r.id}
                  onClick={() => void handleDelete(r.id)}
                  className="rounded-lg p-1.5 text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </section>
    </div>
  );
}
