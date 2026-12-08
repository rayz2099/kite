import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bot,
  Check,
  Copy,
  Eye,
  EyeOff,
  FileCode2,
  Hash,
  KeyRound,
  Loader2,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import type { AgentStatus, UpdateAgentConfigRequest } from "../api/kite";
import {
  getAgentStatus,
  installAgentSkill,
  rotateAgentToken,
  uninstallAgentSkill,
  updateAgentConfig,
} from "../api/kite";
import { useI18n } from "../i18n";
import { GlassSwitch } from "./GlassSwitch";

type SnippetMode = "stdio" | "http";

const BODY_LIMIT_OPTIONS = [4096, 16384, 65536, 262144] as const;

/** 设置页「Agent 接入」卡片：配置本地 HTTP MCP、安全脱敏策略、复制客户端 JSON 并一键安装 Skill。 */
export function AgentSettingsSection() {
  const { t } = useI18n();
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [portDraft, setPortDraft] = useState("18923");
  const [busy, setBusy] = useState(false);
  const [busySkillId, setBusySkillId] = useState<string | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [snippetMode, setSnippetMode] = useState<SnippetMode>("stdio");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await getAgentStatus();
      setStatus(next);
      setPortDraft(String(next.config.httpPort || 18923));
      setErrMsg(null);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function applyUpdate(req: UpdateAgentConfigRequest) {
    setBusy(true);
    try {
      const next = await updateAgentConfig(req);
      setStatus(next);
      setPortDraft(String(next.config.httpPort || 18923));
      setErrMsg(null);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateToken() {
    setBusy(true);
    try {
      const next = await rotateAgentToken();
      setStatus(next);
      setErrMsg(null);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleInstallSkill(id: string) {
    setBusySkillId(id);
    try {
      const next = await installAgentSkill(id);
      setStatus(next);
      setErrMsg(null);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusySkillId(null);
    }
  }

  async function handleUninstallSkill(id: string) {
    setBusySkillId(id);
    try {
      const next = await uninstallAgentSkill(id);
      setStatus(next);
      setErrMsg(null);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusySkillId(null);
    }
  }

  function handleCopy(key: string, text: string) {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    });
  }

  const parsedPort = Number.parseInt(portDraft, 10);
  const portValid =
    Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535;
  const portDirty =
    status !== null &&
    String(status.config.httpPort || 18923) !== portDraft.trim();

  async function commitPort() {
    if (!status || !portDirty) {
      return;
    }
    if (!portValid) {
      setPortDraft(String(status.config.httpPort || 18923));
      return;
    }
    await applyUpdate({ httpPort: parsedPort });
  }

  const configSnippet = useMemo(() => {
    const cmd = status?.stdioCommand || "kite-cli";
    const endpoint =
      status?.httpEndpoint ||
      `http://127.0.0.1:${status?.config.httpPort || 18923}/mcp`;
    const token = status?.config.authToken || "<token>";
    if (snippetMode === "stdio") {
      return JSON.stringify(
        {
          mcpServers: {
            kite: {
              command: cmd,
              args: ["mcp"],
            },
          },
        },
        null,
        2,
      );
    }
    return JSON.stringify(
      {
        mcpServers: {
          kite: {
            type: "http",
            url: endpoint,
            headers: {
              Authorization: `Bearer ${token}`,
            },
          },
        },
      },
      null,
      2,
    );
  }, [snippetMode, status]);

  if (!status) {
    return null;
  }

  const { config } = status;
  const maskedToken = showToken
    ? config.authToken
    : config.authToken.length > 8
      ? `${config.authToken.slice(0, 4)}••••••••${config.authToken.slice(-4)}`
      : "••••••••";

  return (
    <section className="space-y-2">
      <div className="flex items-center justify-between px-1">
        <h2 className="meta-label">{t("settings.groupAgent")}</h2>
        {errMsg && (
          <span className="truncate text-[11px] font-medium text-rose-500">
            {errMsg}
          </span>
        )}
      </div>

      <div className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
        {/* 1. 本地 HTTP MCP 服务开关与实时状态 */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <Bot className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.httpMcp")}</span>
            <span
              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] font-semibold ${
                status.httpRunning
                  ? "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300"
                  : "bg-zinc-500/12 text-[var(--text-muted)]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  status.httpRunning ? "bg-emerald-500" : "bg-zinc-400"
                }`}
              />
              {status.httpRunning
                ? t("agent.httpRunning")
                : t("agent.httpStopped")}
            </span>
          </div>
          <GlassSwitch
            checked={config.httpEnabled}
            disabled={busy}
            label={t("agent.httpMcp")}
            onChange={(next) => void applyUpdate({ httpEnabled: next })}
          />
        </div>

        {/* 2. HTTP MCP 监听端口与 Bearer Token */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <Hash className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.httpPort")}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="font-mono-num text-[11px] text-[var(--text-muted)]">
              127.0.0.1:
            </span>
            <input
              type="number"
              min={1024}
              max={65535}
              value={portDraft}
              onChange={(e) => setPortDraft(e.target.value)}
              onBlur={() => void commitPort()}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              aria-label={t("agent.httpPort")}
              className={`glass-input font-mono-num w-20 rounded-xl px-2 py-1 text-right text-[12px] font-semibold ${
                !portValid ? "border-rose-500/70" : ""
              }`}
            />
            {portDirty && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void commitPort()}
                aria-label={t("common.save")}
                className="tactile flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500 text-white hover:bg-emerald-600 disabled:opacity-45"
              >
                <Check className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <KeyRound className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.authToken")}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <code className="glass-well font-mono-num rounded-lg px-2 py-1 text-[11px] text-[var(--text-secondary)]">
              {maskedToken}
            </code>
            <button
              type="button"
              onClick={() => setShowToken((v) => !v)}
              title={showToken ? "Hide" : "Show"}
              className="glass-pill tactile inline-flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {showToken ? (
                <EyeOff className="h-3.5 w-3.5" />
              ) : (
                <Eye className="h-3.5 w-3.5" />
              )}
            </button>
            <button
              type="button"
              onClick={() => handleCopy("token", config.authToken)}
              title={t("common.copy")}
              className="glass-pill tactile inline-flex h-7 w-7 items-center justify-center rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {copiedKey === "token" ? (
                <Check className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRotateToken()}
              title={t("agent.rotateToken")}
              className="glass-pill tactile inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
            >
              <RefreshCw className="h-3 w-3" />
              <span>{t("agent.rotateToken")}</span>
            </button>
          </div>
        </div>

        {/* 3. 安全策略：只读、脱敏与 Body 截断上限 */}
        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <ShieldAlert className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.readOnly")}</span>
          </div>
          <GlassSwitch
            checked={config.readOnly}
            disabled={busy}
            label={t("agent.readOnly")}
            onChange={(next) => void applyUpdate({ readOnly: next })}
          />
        </div>

        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <Shield className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.redactHeaders")}</span>
          </div>
          <GlassSwitch
            checked={config.redactHeaders}
            disabled={busy}
            label={t("agent.redactHeaders")}
            onChange={(next) => void applyUpdate({ redactHeaders: next })}
          />
        </div>

        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-2.5 text-[13px] font-medium">
            <FileCode2 className="h-4 w-4 text-[var(--text-secondary)]" />
            <span>{t("agent.maxBodyBytes")}</span>
          </div>
          <select
            value={config.maxBodyBytes || 16384}
            disabled={busy}
            onChange={(e) =>
              void applyUpdate({
                maxBodyBytes: Number.parseInt(e.target.value, 10),
              })
            }
            className="glass-input font-mono-num rounded-xl px-2.5 py-1 text-[11.5px] font-semibold text-[var(--text-primary)] disabled:opacity-45"
          >
            {BODY_LIMIT_OPTIONS.map((bytes) => (
              <option key={bytes} value={bytes}>
                {Math.round(bytes / 1024)} KB
              </option>
            ))}
          </select>
        </div>

        {/* 4. MCP 配置 JSON 快速复制 */}
        <div className="space-y-2 px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {t("agent.mcpConfig")}
            </span>
            <div className="flex items-center gap-1.5">
              <div className="glass-well inline-flex rounded-full p-0.5">
                {(["stdio", "http"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setSnippetMode(mode)}
                    className={`rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold transition-colors ${
                      snippetMode === mode
                        ? "glass-pill text-[var(--text-primary)]"
                        : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => handleCopy("snippet", configSnippet)}
                className="glass-pill tactile inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)]"
              >
                {copiedKey === "snippet" ? (
                  <Check className="h-3 w-3 text-emerald-500" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                <span>{t("agent.copyJson")}</span>
              </button>
            </div>
          </div>
          <pre className="glass-well font-mono-num selectable max-h-40 overflow-auto rounded-xl p-2.5 text-[11px] leading-relaxed text-[var(--text-secondary)]">
            {configSnippet}
          </pre>
        </div>

        {/* 5. 外部 Agent Skill 一键安装/更新/卸载 */}
        <div className="space-y-2.5 px-4 py-3">
          <div className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
            <Sparkles className="h-4 w-4 text-sky-500" />
            <span>{t("agent.skillsTitle")}</span>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {status.skillTargets.map((target) => {
              const targetBusy = busySkillId === target.id;
              return (
                <div
                  key={target.id}
                  className="glass-well flex items-center justify-between gap-2 rounded-xl px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate text-[12px] font-semibold text-[var(--text-primary)]">
                        {target.name}
                      </span>
                      {target.installed ? (
                        <span className="rounded-full bg-emerald-500/14 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                          {t("agent.skillInstalled")}
                        </span>
                      ) : (
                        target.detected && (
                          <span className="rounded-full bg-sky-500/14 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                            {t("agent.skillDetected")}
                          </span>
                        )
                      )}
                    </div>
                    <div
                      title={target.path}
                      className="font-mono-num truncate text-[10.5px] text-[var(--text-muted)]"
                    >
                      {target.path}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    {(!target.installed || !target.upToDate) && (
                      <button
                        type="button"
                        disabled={targetBusy}
                        onClick={() => void handleInstallSkill(target.id)}
                        className="glass-pill tactile inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-semibold text-sky-700 disabled:opacity-45 dark:text-sky-300"
                      >
                        {targetBusy && (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        )}
                        <span>
                          {target.installed
                            ? t("agent.skillUpdate")
                            : t("agent.skillInstall")}
                        </span>
                      </button>
                    )}
                    {target.installed && (
                      <button
                        type="button"
                        disabled={targetBusy}
                        onClick={() => void handleUninstallSkill(target.id)}
                        title={t("agent.skillUninstall")}
                        className="glass-pill tactile inline-flex h-6 w-6 items-center justify-center rounded-full text-rose-500 hover:bg-rose-500/15 disabled:opacity-45"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
