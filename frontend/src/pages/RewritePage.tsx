import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  FolderPlus,
  Layers,
  Pencil,
  PencilLine,
  Plus,
  Trash2,
  X,
} from "lucide-react";
import type {
  CoreStatus,
  MITMGroup,
  MITMStatus,
  RewriteRule,
} from "../api/kite";
import {
  addMITMGroup,
  addMITMRewrite,
  getMITMStatus,
  removeMITMGroup,
  removeMITMRewrite,
  toggleMITMGroup,
  toggleMITMRewrite,
  updateMITMGroup,
  updateMITMRewrite,
} from "../api/kite";
import { GlassSwitch } from "../components/GlassSwitch";
import { useI18n } from "../i18n";

interface RewritePageProps {
  core: CoreStatus;
  onError: (msg: string) => void;
}

type RewriteKind =
  | "forward"
  | "redirect"
  | "reject"
  | "header"
  | "mock"
  | "body";
type MatchMode = "prefix" | "regex";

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

function splitCommaInput(raw: string): string[] | undefined {
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function badgeClass(type: string): string {
  switch (type) {
    case "forward":
      return "bg-indigo-500/15 text-indigo-600 dark:text-indigo-300";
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
  if (rule.type === "forward") {
    const reqN = Object.keys(rule.requestSet ?? {}).length;
    const suffix = reqN > 0 ? ` (+${reqN} hdr)` : "";
    return `→ ${rule.target ?? ""}${suffix}`;
  }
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

/** Surge HTTP -> Rewrite 场景分组工作台：支持可整体启停的联调分组、透明转发 (Map Remote) 与自动域名推导。 */
export function RewritePage({ core, onError }: RewritePageProps) {
  const { t } = useI18n();
  const [status, setStatus] = useState<MITMStatus | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});

  // 分组表单状态
  const [groupFormOpen, setGroupFormOpen] = useState(false);
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [groupName, setGroupName] = useState("");
  const [groupDomains, setGroupDomains] = useState("");
  const [groupSuffix, setGroupSuffix] = useState("");
  const [groupErr, setGroupErr] = useState<string | null>(null);

  // 规则表单状态
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [ruleGroupId, setRuleGroupId] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("prefix");
  const [kind, setKind] = useState<RewriteKind>("forward");
  const [urlRegex, setUrlRegex] = useState("");
  const [target, setTarget] = useState("");
  const [insecureSkipVerify, setInsecureSkipVerify] = useState(false);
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

  function openNewGroupForm() {
    setEditingGroupId(null);
    setGroupErr(null);
    setGroupName("");
    setGroupDomains("");
    setGroupSuffix("");
    setFormOpen(false);
    setGroupFormOpen(true);
  }

  function openEditGroupForm(g: MITMGroup) {
    setEditingGroupId(g.id);
    setGroupErr(null);
    setGroupName(g.name);
    setGroupDomains((g.domains ?? []).join(", "));
    setGroupSuffix((g.domainSuffix ?? []).join(", "));
    setFormOpen(false);
    setGroupFormOpen(true);
  }

  async function handleSubmitGroup(e: FormEvent) {
    e.preventDefault();
    setGroupErr(null);
    const id = editingGroupId || `grp-${Date.now()}`;
    const existing = status?.groups?.find((g) => g.id === editingGroupId);
    const payload: MITMGroup = {
      id,
      name: groupName.trim() || id,
      enabled: existing ? existing.enabled : true,
      domains: splitCommaInput(groupDomains),
      domainSuffix: splitCommaInput(groupSuffix),
    };
    setBusyId(id);
    try {
      const next = editingGroupId
        ? await updateMITMGroup(payload)
        : await addMITMGroup(payload);
      setStatus(next);
      setGroupFormOpen(false);
    } catch (err) {
      setGroupErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleGroup(g: MITMGroup, nextVal: boolean) {
    setBusyId(g.id);
    try {
      setStatus(await toggleMITMGroup(g.id, nextVal));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDeleteGroup(id: string) {
    setBusyId(id);
    try {
      setStatus(await removeMITMGroup(id));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  function openNewForm(presetGroupId = "") {
    setEditingId(null);
    setFormErr(null);
    setName("");
    setRuleGroupId(presetGroupId);
    setMatchMode("prefix");
    setKind("forward");
    setUrlRegex("");
    setTarget("");
    setInsecureSkipVerify(false);
    setStatusCode("");
    setReqHeaders("");
    setRespHeaders("");
    setBodyPattern("");
    setBodyReplacement("");
    setMockBody("");
    setGroupFormOpen(false);
    setFormOpen(true);
  }

  function openEditForm(r: RewriteRule) {
    setEditingId(r.id);
    setFormErr(null);
    setName(r.name);
    setRuleGroupId(r.groupId ?? "");
    setMatchMode(r.matchMode === "prefix" ? "prefix" : "regex");
    setKind((r.type as RewriteKind) || "redirect");
    setUrlRegex(r.urlRegex);
    setTarget(r.target ?? "");
    setInsecureSkipVerify(Boolean(r.insecureSkipVerify));
    setStatusCode(r.status ? String(r.status) : "");
    setReqHeaders(formatKVLines(r.requestSet));
    setRespHeaders(formatKVLines(r.responseSet));
    setBodyPattern(r.bodyPattern ?? "");
    setBodyReplacement(r.bodyReplacement ?? "");
    setMockBody(r.mockBody ?? "");
    setGroupFormOpen(false);
    setFormOpen(true);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setFormErr(null);
    const id = editingId || `rw-${Date.now()}`;
    const existing = status?.rewrites?.find((r) => r.id === editingId);
    const parsedStatus = statusCode.trim() ? Number(statusCode.trim()) : 0;
    const payload: RewriteRule = {
      id,
      name: name.trim() || id,
      groupId: ruleGroupId || undefined,
      matchMode,
      enabled: existing ? existing.enabled : true,
      type: kind,
      urlRegex: urlRegex.trim(),
      methods: existing?.methods,
      priority: existing?.priority,
      status:
        kind === "redirect" || kind === "reject" || kind === "mock"
          ? Number.isFinite(parsedStatus)
            ? parsedStatus
            : 0
          : 0,
      target:
        kind === "forward" || kind === "redirect"
          ? target.trim() || undefined
          : undefined,
      insecureSkipVerify: kind === "forward" ? insecureSkipVerify : undefined,
      requestSet:
        kind === "forward" || kind === "header"
          ? parseKVLines(reqHeaders)
          : undefined,
      requestRemove:
        kind === "forward" || kind === "header"
          ? existing?.requestRemove
          : undefined,
      responseSet:
        kind === "forward" || kind === "header" || kind === "mock"
          ? parseKVLines(respHeaders)
          : undefined,
      responseRemove:
        kind === "forward" || kind === "header" || kind === "mock"
          ? existing?.responseRemove
          : undefined,
      bodyPattern: kind === "body" ? bodyPattern.trim() || undefined : undefined,
      bodyReplacement:
        kind === "body" ? bodyReplacement || undefined : undefined,
      mockBody: kind === "mock" ? mockBody || undefined : undefined,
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

  function derivedDomainsFor(groupId: string): string[] {
    const scope = (status?.derivedScopes ?? []).find(
      (ds) => ds.id === `group:${groupId}`,
    );
    if (!scope) {
      return [];
    }
    return [
      ...(scope.domain ?? []),
      ...(scope.domain_suffix ?? []).map((s) => `*${s}`),
    ];
  }

  const groups = status?.groups ?? [];
  const rewrites = status?.rewrites ?? [];
  const ungrouped = rewrites.filter(
    (r) => !r.groupId || !groups.some((g) => g.id === r.groupId),
  );

  function renderRuleRow(r: RewriteRule) {
    return (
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
              {r.matchMode === "prefix" && (
                <span className="shrink-0 rounded bg-[var(--glass-subtle)] px-1 py-0.5 font-mono text-[9.5px] text-[var(--text-muted)]">
                  PREFIX
                </span>
              )}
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
    );
  }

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
            {groups.length} / {rewrites.length}
          </span>
          {!core.running && (
            <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-600 dark:text-amber-300">
              {t("capture.coreOffline")}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() =>
              groupFormOpen ? setGroupFormOpen(false) : openNewGroupForm()
            }
            className="glass-pill tactile inline-flex h-8 items-center gap-1.5 rounded-xl px-2.5 text-[11.5px] font-medium text-[var(--text-primary)]"
          >
            <FolderPlus className="h-3.5 w-3.5 text-sky-500" />
            <span>{t("rewrite.groupNew")}</span>
          </button>
          <button
            type="button"
            onClick={() => (formOpen ? setFormOpen(false) : openNewForm())}
            className="tactile inline-flex h-8 items-center gap-1 rounded-xl bg-sky-500 px-2.5 text-[11.5px] font-medium text-white hover:bg-sky-600"
          >
            {formOpen ? (
              <X className="h-3.5 w-3.5" />
            ) : (
              <>
                <Plus className="h-3.5 w-3.5" />
                <span>{t("rewrite.addRule")}</span>
              </>
            )}
          </button>
        </div>
      </section>

      {/* 新建/编辑分组表单 */}
      {groupFormOpen && (
        <form
          onSubmit={(e) => void handleSubmitGroup(e)}
          className="glass-card space-y-2.5 rounded-2xl p-4"
        >
          {groupErr && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[12px] text-rose-600 dark:text-rose-300">
              {groupErr}
            </div>
          )}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <input
              type="text"
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
              placeholder={t("rewrite.groupName")}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
            <input
              type="text"
              value={groupDomains}
              onChange={(e) => setGroupDomains(e.target.value)}
              placeholder={t("rewrite.groupExtraDomains")}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
            <input
              type="text"
              value={groupSuffix}
              onChange={(e) => setGroupSuffix(e.target.value)}
              placeholder={t("rewrite.groupExtraSuffix")}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setGroupFormOpen(false)}
              className="glass-pill inline-flex h-8 w-8 items-center justify-center rounded-xl text-[var(--text-secondary)]"
            >
              <X className="h-4 w-4" />
            </button>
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

      {/* 新增 / 编辑规则内联表单 */}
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
              value={ruleGroupId}
              onChange={(e) => setRuleGroupId(e.target.value)}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            >
              <option value="">{t("rewrite.groupDefault")}</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as RewriteKind)}
              className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
            >
              <option value="forward">{t("rewrite.typeForward")}</option>
              <option value="redirect">{t("rewrite.typeRedirect")}</option>
              <option value="reject">{t("rewrite.typeReject")}</option>
              <option value="header">{t("rewrite.typeHeader")}</option>
              <option value="mock">{t("rewrite.typeMock")}</option>
              <option value="body">{t("rewrite.typeBody")}</option>
            </select>
            <div className="flex items-center gap-1 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] p-0.5">
              {(["prefix", "regex"] as MatchMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setMatchMode(mode)}
                  className={`flex-1 rounded-md py-1 text-[11px] font-medium transition-colors ${
                    matchMode === mode
                      ? "bg-sky-500 text-white"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {mode === "prefix"
                    ? t("rewrite.matchPrefix")
                    : t("rewrite.matchRegex")}
                </button>
              ))}
            </div>
          </div>

          <input
            type="text"
            value={urlRegex}
            onChange={(e) => setUrlRegex(e.target.value)}
            placeholder={
              matchMode === "prefix"
                ? "https://m.duitang.com/static/"
                : "^https://api\\.example\\.com/(.*)$"
            }
            className="w-full rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
          />

          {kind === "forward" && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder={t("rewrite.forwardTarget")}
                  className="min-w-[240px] flex-1 rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
                />
                <label className="flex shrink-0 cursor-pointer items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={insecureSkipVerify}
                    onChange={(e) => setInsecureSkipVerify(e.target.checked)}
                    className="rounded border-[var(--glass-border)]"
                  />
                  <span>{t("rewrite.insecureSkipVerify")}</span>
                </label>
              </div>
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
            </div>
          )}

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
              type="button"
              onClick={() => setFormOpen(false)}
              className="glass-pill inline-flex h-8 w-8 items-center justify-center rounded-xl text-[var(--text-secondary)]"
            >
              <X className="h-4 w-4" />
            </button>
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

      {/* 分组卡片列表 */}
      {groups.map((g) => {
        const groupRules = rewrites.filter((r) => r.groupId === g.id);
        const derived = derivedDomainsFor(g.id);
        const isCollapsed = Boolean(collapsed[g.id]);
        return (
          <section
            key={g.id}
            className="glass-card overflow-hidden rounded-2xl"
          >
            <div className="flex items-center justify-between gap-3 border-b border-[var(--glass-divider)] px-4 py-2.5">
              <div className="flex min-w-0 flex-1 items-center gap-2.5">
                <button
                  type="button"
                  onClick={() =>
                    setCollapsed((prev) => ({
                      ...prev,
                      [g.id]: !prev[g.id],
                    }))
                  }
                  className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {isCollapsed ? (
                    <ChevronRight className="h-4 w-4" />
                  ) : (
                    <ChevronDown className="h-4 w-4" />
                  )}
                </button>
                <GlassSwitch
                  checked={g.enabled}
                  disabled={busyId === g.id}
                  label={g.name}
                  onChange={(next) => void handleToggleGroup(g, next)}
                />
                <Layers className="h-3.5 w-3.5 shrink-0 text-sky-500" />
                <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                  {g.name}
                </span>
                <span className="rounded-full bg-[var(--glass-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                  {groupRules.length}
                </span>
                {derived.length > 0 && (
                  <div className="hidden flex-wrap items-center gap-1 sm:flex">
                    {derived.slice(0, 4).map((d) => (
                      <span
                        key={d}
                        className="rounded-md bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-600 dark:text-sky-300"
                      >
                        {d}
                      </span>
                    ))}
                    {derived.length > 4 && (
                      <span className="text-[10px] text-[var(--text-muted)]">
                        +{derived.length - 4}
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div className="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  title={t("rewrite.addRule")}
                  onClick={() => openNewForm(g.id)}
                  className="rounded-lg p-1.5 text-sky-500 hover:bg-sky-500/12"
                >
                  <Plus className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => openEditGroupForm(g)}
                  className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--glass-subtle)] hover:text-[var(--text-primary)]"
                >
                  <Pencil className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  disabled={busyId === g.id}
                  onClick={() => void handleDeleteGroup(g.id)}
                  className="rounded-lg p-1.5 text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {!isCollapsed && (
              <div className="divide-y divide-[var(--glass-divider)]">
                {groupRules.length === 0 ? (
                  <div className="py-6 text-center text-[11.5px] text-[var(--text-muted)]">
                    {t("rewrite.empty")}
                  </div>
                ) : (
                  groupRules.map(renderRuleRow)
                )}
              </div>
            )}
          </section>
        );
      })}

      {/* 默认分组（未归组规则） */}
      {(ungrouped.length > 0 || groups.length === 0) && (
        <section className="glass-card overflow-hidden rounded-2xl">
          {groups.length > 0 && (
            <div className="flex items-center justify-between border-b border-[var(--glass-divider)] px-4 py-2 text-[12px] font-medium text-[var(--text-secondary)]">
              <div className="flex items-center gap-2">
                <span>{t("rewrite.groupDefault")}</span>
                <span className="rounded-full bg-[var(--glass-subtle)] px-1.5 py-0.5 font-mono text-[10.5px]">
                  {ungrouped.length}
                </span>
              </div>
              {derivedDomainsFor("default").length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {derivedDomainsFor("default").map((d) => (
                    <span
                      key={d}
                      className="rounded-md bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-600 dark:text-sky-300"
                    >
                      {d}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
          <div className="divide-y divide-[var(--glass-divider)]">
            {ungrouped.length === 0 ? (
              <div className="py-10 text-center text-[12px] text-[var(--text-muted)]">
                {t("rewrite.empty")}
              </div>
            ) : (
              ungrouped.map(renderRuleRow)
            )}
          </div>
        </section>
      )}
    </div>
  );
}
