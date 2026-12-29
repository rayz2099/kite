import { useCallback, useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import {
  AlertTriangle,
  Check,
  Copy,
  Filter,
  LockOpen,
  Plus,
  QrCode,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Square,
  Trash2,
} from "lucide-react";
import type { CoreStatus, MITMStatus, OnboardingInfo } from "../api/kite";
import {
  addMITMScope,
  exportMITMCACertPEM,
  getMITMStatus,
  installMITMCA,
  removeMITMScope,
  setMITMEnabled,
  setMITMSkipMediaBody,
  startMITMOnboarding,
  stopMITMOnboarding,
} from "../api/kite";
import type { NavTab } from "../components/AppShell";
import { GlassSwitch } from "../components/GlassSwitch";
import { useI18n } from "../i18n";

interface DecryptPageProps {
  core: CoreStatus;
  allowLan: boolean;
  mixedPort: number;
  onEnableAllowLan: () => Promise<void>;
  onNavigate: (tab: NavTab) => void;
  onError: (msg: string) => void;
}

function splitCommaInput(raw: string): string[] | undefined {
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

/** Surge HTTP -> Decrypt 极简图标化视图：减少大段说明文案，通过状态徽章与图标按钮组织操作。 */
export function DecryptPage({
  core,
  allowLan,
  mixedPort,
  onEnableAllowLan,
  onNavigate,
  onError,
}: DecryptPageProps) {
  const { t } = useI18n();
  const [status, setStatus] = useState<MITMStatus | null>(null);
  const [busyToggle, setBusyToggle] = useState(false);
  const [busySkipMedia, setBusySkipMedia] = useState(false);
  const [caBusy, setCaBusy] = useState(false);
  const [copiedPem, setCopiedPem] = useState(false);

  const [scopeId, setScopeId] = useState("");
  const [domains, setDomains] = useState("");
  const [suffixes, setSuffixes] = useState("");
  const [processes, setProcesses] = useState("");
  const [clientIps, setClientIps] = useState("");
  const [scopeBusy, setScopeBusy] = useState(false);
  const [scopeErr, setScopeErr] = useState<string | null>(null);

  const [onboarding, setOnboarding] = useState<OnboardingInfo | null>(null);
  const [qrDataURL, setQrDataURL] = useState<string | null>(null);
  const [mobileBusy, setMobileBusy] = useState(false);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await getMITMStatus();
      setStatus(next);
      if (next.onboarding?.running) {
        setOnboarding(next.onboarding);
        if (next.onboarding.url) {
          const qr = await QRCode.toDataURL(next.onboarding.url, {
            width: 172,
            margin: 1,
          });
          setQrDataURL(qr);
        }
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }, [onError]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus, core.running]);

  useEffect(() => {
    return () => {
      void stopMITMOnboarding().catch(() => {});
    };
  }, []);

  async function handleToggleEnabled(nextVal: boolean) {
    setBusyToggle(true);
    try {
      setStatus(await setMITMEnabled(nextVal));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyToggle(false);
    }
  }

  async function handleToggleSkipMedia(nextVal: boolean) {
    setBusySkipMedia(true);
    try {
      setStatus(await setMITMSkipMediaBody(nextVal));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusySkipMedia(false);
    }
  }

  async function handleInstallCA() {
    setCaBusy(true);
    try {
      setStatus(await installMITMCA());
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setCaBusy(false);
    }
  }

  async function handleCopyPEM() {
    try {
      await navigator.clipboard.writeText(await exportMITMCACertPEM());
      setCopiedPem(true);
      setTimeout(() => setCopiedPem(false), 1500);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleAddScope(e: FormEvent) {
    e.preventDefault();
    setScopeErr(null);
    setScopeBusy(true);
    try {
      const next = await addMITMScope({
        id: scopeId.trim(),
        domain: splitCommaInput(domains),
        domain_suffix: splitCommaInput(suffixes),
        process_name: splitCommaInput(processes),
        client_ip: splitCommaInput(clientIps),
      });
      setStatus(next);
      setScopeId("");
      setDomains("");
      setSuffixes("");
      setProcesses("");
      setClientIps("");
    } catch (err) {
      setScopeErr(err instanceof Error ? err.message : String(err));
    } finally {
      setScopeBusy(false);
    }
  }

  async function handleRemoveScope(id: string) {
    setScopeErr(null);
    setScopeBusy(true);
    try {
      setStatus(await removeMITMScope(id));
    } catch (err) {
      setScopeErr(err instanceof Error ? err.message : String(err));
    } finally {
      setScopeBusy(false);
    }
  }

  async function handleStartOnboarding() {
    setMobileBusy(true);
    try {
      const info = await startMITMOnboarding();
      setOnboarding(info);
      if (info.url) {
        setQrDataURL(await QRCode.toDataURL(info.url, { width: 172, margin: 1 }));
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setMobileBusy(false);
    }
  }

  async function handleStopOnboarding() {
    setMobileBusy(true);
    try {
      await stopMITMOnboarding();
      setOnboarding(null);
      setQrDataURL(null);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setMobileBusy(false);
    }
  }

  async function handleAllowLan() {
    setMobileBusy(true);
    try {
      await onEnableAllowLan();
      if (onboarding?.running) {
        setOnboarding(await startMITMOnboarding());
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setMobileBusy(false);
    }
  }

  const scopes = status?.scopes ?? [];
  const derivedScopes = status?.derivedScopes ?? [];
  const totalScopeCount = scopes.length + derivedScopes.length;

  return (
    <div className="h-full overflow-y-auto px-6 pb-6 pt-2">
      <div className="mx-auto max-w-4xl space-y-3.5">
        {/* 总控卡片 */}
        <section className="glass-card divide-y divide-[var(--glass-divider)] rounded-2xl">
          <div className="flex items-center justify-between gap-3 px-4 py-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-500/15 text-sky-500">
                <LockOpen className="h-4 w-4" />
              </div>
              <span className="text-[14px] font-semibold text-[var(--text-primary)]">
                {t("decrypt.title")}
              </span>
              {!core.running && (
                <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-300">
                  {t("capture.coreOffline")}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                title={t("decrypt.openCapture")}
                aria-label={t("decrypt.openCapture")}
                onClick={() => onNavigate("capture")}
                className="glass-pill inline-flex h-8 w-8 items-center justify-center rounded-xl text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <ScanSearch className="h-4 w-4 text-sky-500" />
              </button>
              <GlassSwitch
                checked={Boolean(status?.enabled)}
                disabled={busyToggle}
                label={t("capture.decrypt")}
                onChange={(next) => void handleToggleEnabled(next)}
              />
            </div>
          </div>

          <div className="flex items-center justify-between gap-3 px-4 py-2.5">
            <div className="min-w-0">
              <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                {t("decrypt.skipMediaTitle")}
              </div>
              <div className="text-[11px] text-[var(--text-muted)]">
                {t("decrypt.skipMediaHint")}
              </div>
            </div>
            <GlassSwitch
              checked={status?.skipMediaBody ?? true}
              disabled={busySkipMedia}
              label={t("decrypt.skipMediaTitle")}
              onChange={(next) => void handleToggleSkipMedia(next)}
            />
          </div>
        </section>

        {/* Root CA 信任 */}
        <section className="glass-card rounded-2xl p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {status?.caTrusted ? (
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-amber-500" />
              )}
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                {t("capture.desktopCaTitle")}
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                  status?.caTrusted
                    ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                    : "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                }`}
              >
                {status?.caTrusted
                  ? t("capture.caTrusted")
                  : t("capture.caUntrusted")}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={caBusy}
                onClick={() => void handleInstallCA()}
                className="tactile inline-flex items-center gap-1 rounded-lg bg-sky-500 px-2.5 py-1 text-[11.5px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>{t("capture.installCa")}</span>
              </button>
              <button
                type="button"
                disabled={caBusy}
                title={t("capture.copyPem")}
                onClick={() => void handleCopyPEM()}
                className="glass-pill inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11.5px] text-[var(--text-primary)]"
              >
                {copiedPem ? (
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>
                  {copiedPem ? t("capture.copied") : "PEM"}
                </span>
              </button>
            </div>
          </div>

          <div className="mt-2.5 space-y-1 rounded-xl bg-[var(--glass-subtle)] px-3 py-2 font-mono text-[11px] text-[var(--text-secondary)]">
            <div className="truncate">{status?.caCertPath ?? "-"}</div>
            <div className="truncate text-[10.5px] text-[var(--text-muted)]">
              {status?.caFingerprint ?? "-"}
            </div>
          </div>
        </section>

        {/* 解密范围 */}
        <section className="glass-card rounded-2xl p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Filter className="h-4 w-4 text-sky-500" />
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                {t("capture.scopeModalTitle")}
              </span>
              <span className="rounded-full bg-[var(--glass-subtle)] px-2 py-0.5 text-[10.5px] text-[var(--text-secondary)]">
                {totalScopeCount === 0
                  ? t("capture.scopeAllDefault")
                  : `${totalScopeCount}`}
              </span>
            </div>
          </div>

          {derivedScopes.length > 0 && (
            <div className="mt-2.5 rounded-xl bg-sky-500/6 px-3 py-2">
              <div className="mb-1.5 text-[10.5px] font-medium text-sky-600 dark:text-sky-300">
                {t("decrypt.derivedScopesTitle")}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {derivedScopes.map((ds) => {
                  const rawId = ds.id.replace(/^group:/, "");
                  const groupObj = status?.groups?.find((g) => g.id === rawId);
                  const label = groupObj?.name || rawId;
                  const hosts = [
                    ...(ds.domain ?? []),
                    ...(ds.domain_suffix ?? []).map((s) => `*.${s}`),
                  ];
                  return (
                    <span
                      key={ds.id}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/20 bg-[var(--glass-panel)] px-2 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]"
                    >
                      <span className="font-semibold text-sky-600 dark:text-sky-300">
                        {label}
                      </span>
                      <span>{hosts.join(", ")}</span>
                    </span>
                  );
                })}
              </div>
            </div>
          )}

          {scopes.length > 0 && (
            <div className="mt-2.5 space-y-1.5">
              {scopes.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between gap-2 rounded-xl bg-[var(--glass-subtle)] px-3 py-1.5 text-[11.5px]"
                >
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                    <span className="font-mono font-semibold text-[var(--text-primary)]">
                      {s.id}
                    </span>
                    {s.domain && s.domain.length > 0 && (
                      <span className="font-mono text-[var(--text-secondary)]">
                        {s.domain.join(", ")}
                      </span>
                    )}
                    {s.domain_suffix && s.domain_suffix.length > 0 && (
                      <span className="font-mono text-[var(--text-secondary)]">
                        *{s.domain_suffix.join(", *")}
                      </span>
                    )}
                    {s.process_name && s.process_name.length > 0 && (
                      <span className="font-mono text-[var(--text-secondary)]">
                        /{s.process_name.join(", ")}/
                      </span>
                    )}
                    {s.client_ip && s.client_ip.length > 0 && (
                      <span className="font-mono text-[var(--text-secondary)]">
                        {s.client_ip.join(", ")}
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={scopeBusy}
                    title={t("capture.scopeDelete")}
                    aria-label={t("capture.scopeDelete")}
                    onClick={() => void handleRemoveScope(s.id)}
                    className="rounded-lg p-1 text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}

          <form
            onSubmit={(e) => void handleAddScope(e)}
            className="mt-2.5 space-y-2 border-t border-[var(--glass-divider)] pt-2.5"
          >
            {scopeErr && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11.5px] text-rose-600 dark:text-rose-300">
                {scopeErr}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
              <input
                type="text"
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                placeholder={t("capture.scopeId")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
                placeholder={t("capture.scopeDomains")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={suffixes}
                onChange={(e) => setSuffixes(e.target.value)}
                placeholder={t("capture.scopeSuffixes")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={processes}
                onChange={(e) => setProcesses(e.target.value)}
                placeholder={t("capture.scopeProcesses")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <input
                type="text"
                value={clientIps}
                onChange={(e) => setClientIps(e.target.value)}
                placeholder={t("capture.scopeClientIps")}
                className="rounded-lg border border-[var(--glass-border)] bg-[var(--glass-input)] px-2.5 py-1 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-sky-500/60"
              />
              <button
                type="submit"
                disabled={scopeBusy}
                title={t("capture.scopeAdd")}
                aria-label={t("capture.scopeAdd")}
                className="tactile inline-flex items-center justify-center rounded-lg bg-sky-500 px-2.5 py-1 text-[11.5px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
              >
                <Plus className="h-3.5 w-3.5" />
              </button>
            </div>
          </form>
        </section>

        {/* 移动端扫码接入 */}
        <section className="glass-card rounded-2xl p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Smartphone className="h-4 w-4 text-emerald-500" />
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                {t("capture.mobileSectionTitle")}
              </span>
              {!allowLan && (
                <button
                  type="button"
                  disabled={mobileBusy}
                  onClick={() => void handleAllowLan()}
                  className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10.5px] font-medium text-amber-600 hover:bg-amber-500/25 dark:text-amber-300"
                >
                  <AlertTriangle className="h-3 w-3" />
                  <span>{t("capture.allowLanWarning")} · {t("capture.enableAllowLan")}</span>
                </button>
              )}
            </div>

            {onboarding?.running ? (
              <button
                type="button"
                disabled={mobileBusy}
                onClick={() => void handleStopOnboarding()}
                className="glass-pill inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11.5px] font-medium text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
              >
                <Square className="h-3 w-3" />
                <span>{t("decrypt.mobileStop")}</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={mobileBusy}
                onClick={() => void handleStartOnboarding()}
                className="tactile inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-2.5 py-1 text-[11.5px] font-medium text-white hover:bg-emerald-600 disabled:opacity-45"
              >
                <QrCode className="h-3.5 w-3.5" />
                <span>{t("decrypt.mobileStart")}</span>
              </button>
            )}
          </div>

          {onboarding?.running && (
            <div className="mt-3 flex flex-col gap-3 rounded-xl bg-[var(--glass-subtle)] p-3 sm:flex-row sm:items-center">
              <div className="flex shrink-0 items-center justify-center rounded-lg bg-white p-1.5 shadow-sm">
                {qrDataURL ? (
                  <img
                    src={qrDataURL}
                    alt={onboarding.url}
                    className="h-[136px] w-[136px]"
                  />
                ) : (
                  <div className="flex h-[136px] w-[136px] items-center justify-center text-[11px] text-slate-400">
                    ...
                  </div>
                )}
              </div>

              <div className="min-w-0 flex-1 space-y-1.5 text-[11.5px] text-[var(--text-secondary)]">
                <div className="flex items-center gap-2">
                  <span className="text-[var(--text-muted)]">{t("capture.onboardingUrl")}:</span>
                  <span className="truncate font-mono text-[var(--text-primary)]">{onboarding.url}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[var(--text-muted)]">{t("capture.proxyAddress")}:</span>
                  <span className="font-mono font-semibold text-sky-600 dark:text-sky-300">
                    {onboarding.proxyHost}:{onboarding.proxyPort || mixedPort}
                  </span>
                </div>
                <div className="space-y-0.5 border-t border-[var(--glass-divider)] pt-1.5 text-[11px] text-[var(--text-muted)]">
                  <div>{t("capture.iosGuide")}</div>
                  <div>{t("capture.androidGuide")}</div>
                  <div className="text-[10.5px] opacity-85">{t("capture.androidNote")}</div>
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
