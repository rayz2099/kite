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

/** 将逗号分隔输入框解析为去空白切片，空值返回 undefined 以保留后端 omitempty 语义。 */
function splitCommaInput(raw: string): string[] | undefined {
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

/** Surge HTTP -> Decrypt 对齐视图：集中管理 MITM 开关、Root CA 信任、解密范围规则与移动端扫码接入。 */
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
            width: 184,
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
      // 页面离开时停止临时局域网证书 HTTP 服务，避免后台持续占用端口。
      void stopMITMOnboarding().catch(() => {});
    };
  }, []);

  async function handleToggleEnabled(nextVal: boolean) {
    setBusyToggle(true);
    try {
      const next = await setMITMEnabled(nextVal);
      setStatus(next);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyToggle(false);
    }
  }

  async function handleInstallCA() {
    setCaBusy(true);
    try {
      const next = await installMITMCA();
      setStatus(next);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setCaBusy(false);
    }
  }

  async function handleCopyPEM() {
    try {
      const pem = await exportMITMCACertPEM();
      await navigator.clipboard.writeText(pem);
      setCopiedPem(true);
      setTimeout(() => setCopiedPem(false), 1600);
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
      const next = await removeMITMScope(id);
      setStatus(next);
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
        const qr = await QRCode.toDataURL(info.url, { width: 184, margin: 1 });
        setQrDataURL(qr);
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
        const info = await startMITMOnboarding();
        setOnboarding(info);
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setMobileBusy(false);
    }
  }

  const scopes = status?.scopes ?? [];

  return (
    <div className="h-full overflow-y-auto px-6 pb-6 pt-2">
      <div className="mx-auto max-w-4xl space-y-4">
        {/* 顶部概览与 MITM 解密总开关卡片 */}
        <section className="glass-card rounded-2xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-sky-500/15 text-sky-500">
                <LockOpen className="h-4 w-4" />
              </div>
              <div>
                <h1 className="text-[16px] font-semibold text-[var(--text-primary)]">
                  {t("decrypt.title")}
                </h1>
                <p className="mt-0.5 text-[12px] text-[var(--text-secondary)]">
                  {t("decrypt.subtitle")}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate("capture")}
                className="glass-pill inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
              >
                <ScanSearch className="h-3.5 w-3.5 text-sky-500" />
                <span>{t("decrypt.openCapture")}</span>
              </button>

              <div className="flex items-center gap-2 rounded-xl bg-[var(--glass-subtle)] px-3 py-1.5">
                <GlassSwitch
                  checked={Boolean(status?.enabled)}
                  disabled={busyToggle}
                  label={t("capture.decrypt")}
                  onChange={(next) => void handleToggleEnabled(next)}
                />
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  {t("capture.decrypt")}
                </span>
              </div>
            </div>
          </div>

          {!core.running && (
            <div className="mt-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-700 dark:text-amber-300">
              {t("capture.coreOffline")}
            </div>
          )}
        </section>

        {/* 本机 Root CA 信任管理 */}
        <section className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[14px] font-semibold text-[var(--text-primary)]">
              {status?.caTrusted ? (
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-amber-500" />
              )}
              <span>{t("capture.desktopCaTitle")}</span>
            </div>
            <span
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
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

          <div className="mt-3 space-y-1.5 rounded-xl bg-[var(--glass-subtle)] p-3 text-[11.5px]">
            <div className="flex gap-2">
              <span className="shrink-0 text-[var(--text-muted)]">
                {t("capture.certPath")}:
              </span>
              <span className="break-all font-mono text-[var(--text-primary)]">
                {status?.caCertPath ?? "-"}
              </span>
            </div>
            <div className="flex gap-2">
              <span className="shrink-0 text-[var(--text-muted)]">
                {t("capture.fingerprint")}:
              </span>
              <span className="break-all font-mono text-[var(--text-primary)]">
                {status?.caFingerprint ?? "-"}
              </span>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={caBusy}
              onClick={() => void handleInstallCA()}
              className="tactile inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{t("capture.installCa")}</span>
            </button>
            <button
              type="button"
              disabled={caBusy}
              onClick={() => void handleCopyPEM()}
              className="tactile glass-pill inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
            >
              {copiedPem ? (
                <Check className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>
                {copiedPem ? t("capture.copied") : t("capture.copyPem")}
              </span>
            </button>
          </div>
        </section>

        {/* 多维度解密范围白名单（域名 / 进程 / 移动设备 IP） */}
        <section className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Filter className="h-4 w-4 text-sky-500" />
              <h2 className="text-[14px] font-semibold text-[var(--text-primary)]">
                {t("capture.scopeModalTitle")} ({scopes.length})
              </h2>
            </div>
          </div>
          <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
            {t("capture.scopeModalDesc")}
          </p>

          <div className="mt-3 space-y-1.5">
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
                    disabled={scopeBusy}
                    onClick={() => void handleRemoveScope(s.id)}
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
            onSubmit={(e) => void handleAddScope(e)}
            className="mt-4 space-y-2.5 border-t border-[var(--glass-divider)] pt-3"
          >
            {scopeErr && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[12px] text-rose-600 dark:text-rose-300">
                {scopeErr}
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="block sm:col-span-2">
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
                disabled={scopeBusy}
                className="tactile inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("capture.scopeAdd")}</span>
              </button>
            </div>
          </form>
        </section>

        {/* 移动端扫码接入（局域网 HTTP 证书引导） */}
        <section className="glass-card rounded-2xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Smartphone className="h-4 w-4 text-emerald-500" />
              <h2 className="text-[14px] font-semibold text-[var(--text-primary)]">
                {t("capture.mobileSectionTitle")}
              </h2>
            </div>

            {onboarding?.running ? (
              <button
                type="button"
                disabled={mobileBusy}
                onClick={() => void handleStopOnboarding()}
                className="tactile glass-pill inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[12px] font-medium text-rose-500 hover:bg-rose-500/12 disabled:opacity-45"
              >
                <Square className="h-3 w-3" />
                <span>{t("decrypt.mobileStop")}</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={mobileBusy}
                onClick={() => void handleStartOnboarding()}
                className="tactile inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-emerald-600 disabled:opacity-45"
              >
                <QrCode className="h-3.5 w-3.5" />
                <span>{t("decrypt.mobileStart")}</span>
              </button>
            )}
          </div>

          {!allowLan && (
            <div className="mt-3 flex items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/12 px-3 py-2 text-[12px] text-amber-700 dark:text-amber-300">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{t("capture.allowLanWarning")}</span>
              </div>
              <button
                type="button"
                disabled={mobileBusy}
                onClick={() => void handleAllowLan()}
                className="shrink-0 rounded-lg bg-amber-500 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-600 disabled:opacity-45"
              >
                {t("capture.enableAllowLan")}
              </button>
            </div>
          )}

          {!onboarding?.running ? (
            <p className="mt-3 text-[12px] text-[var(--text-secondary)]">
              {t("decrypt.mobileHint")}
            </p>
          ) : (
            <div className="mt-3 flex flex-col gap-4 rounded-xl bg-[var(--glass-subtle)] p-3.5 sm:flex-row sm:items-start">
              <div className="flex shrink-0 flex-col items-center justify-center rounded-xl bg-white p-2 shadow-sm">
                {qrDataURL ? (
                  <img
                    src={qrDataURL}
                    alt={onboarding.url}
                    className="h-[156px] w-[156px]"
                  />
                ) : (
                  <div className="flex h-[156px] w-[156px] items-center justify-center text-[11px] text-slate-400">
                    ...
                  </div>
                )}
              </div>

              <div className="min-w-0 flex-1 space-y-2 text-[12px] text-[var(--text-secondary)]">
                <div>
                  <span className="text-[11px] text-[var(--text-muted)]">
                    {t("capture.onboardingUrl")}
                  </span>
                  <div className="break-all font-mono text-[12px] text-[var(--text-primary)]">
                    {onboarding.url}
                  </div>
                </div>

                <div>
                  <span className="text-[11px] text-[var(--text-muted)]">
                    {t("capture.proxyAddress")}
                  </span>
                  <div className="font-mono text-[12px] font-semibold text-sky-600 dark:text-sky-300">
                    {onboarding.proxyHost}:{onboarding.proxyPort || mixedPort}
                  </div>
                </div>

                {onboarding.lanIps && onboarding.lanIps.length > 0 && (
                  <div>
                    <span className="text-[11px] text-[var(--text-muted)]">
                      {t("capture.lanIps")}
                    </span>
                    <div className="font-mono text-[11px] text-[var(--text-primary)]">
                      {onboarding.lanIps.join(" · ")}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5 border-t border-[var(--glass-divider)] pt-2 text-[11px] leading-relaxed">
                  <p>{t("capture.iosGuide")}</p>
                  <p>{t("capture.androidGuide")}</p>
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
