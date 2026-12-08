import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  AlertTriangle,
  Check,
  Copy,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  X,
} from "lucide-react";
import type { MITMStatus, OnboardingInfo } from "../api/kite";
import {
  exportMITMCACertPEM,
  installMITMCA,
  startMITMOnboarding,
  stopMITMOnboarding,
} from "../api/kite";
import { useI18n } from "../i18n";

interface MITMOnboardingModalProps {
  status: MITMStatus;
  allowLan: boolean;
  mixedPort: number;
  onEnableAllowLan: () => Promise<void>;
  onUpdated: (next: MITMStatus) => void;
  onClose: () => void;
}

/** Root CA 本机一键安装与局域网移动端扫码接入弹窗，开启时按需启动临时 HTTP 服务并在关闭时释放端口。 */
export function MITMOnboardingModal({
  status,
  allowLan,
  mixedPort,
  onEnableAllowLan,
  onUpdated,
  onClose,
}: MITMOnboardingModalProps) {
  const { t } = useI18n();
  const [info, setInfo] = useState<OnboardingInfo | null>(null);
  const [qrDataURL, setQrDataURL] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copiedPem, setCopiedPem] = useState(false);
  const [modalErr, setModalErr] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function bootOnboarding() {
      try {
        const res = await startMITMOnboarding();
        if (!active) {
          return;
        }
        setInfo(res);
        if (res.url) {
          const qr = await QRCode.toDataURL(res.url, { width: 184, margin: 1 });
          if (active) {
            setQrDataURL(qr);
          }
        }
      } catch (err) {
        if (active) {
          setModalErr(err instanceof Error ? err.message : String(err));
        }
      }
    }
    void bootOnboarding();
    return () => {
      active = false;
      void stopMITMOnboarding().catch(() => {});
    };
  }, []);

  async function handleInstallCA() {
    setModalErr(null);
    setBusy(true);
    try {
      const next = await installMITMCA();
      onUpdated(next);
    } catch (err) {
      setModalErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleCopyPEM() {
    setModalErr(null);
    try {
      const pem = await exportMITMCACertPEM();
      await navigator.clipboard.writeText(pem);
      setCopiedPem(true);
      setTimeout(() => setCopiedPem(false), 1600);
    } catch (err) {
      setModalErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleAllowLan() {
    setModalErr(null);
    setBusy(true);
    try {
      await onEnableAllowLan();
      const refreshed = await startMITMOnboarding();
      setInfo(refreshed);
    } catch (err) {
      setModalErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/35 p-4 backdrop-blur-sm">
      <div className="glass-card flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-[var(--glass-border-strong)] p-5 shadow-2xl">
        <div className="flex items-center justify-between border-b border-[var(--glass-divider)] pb-3">
          <div className="flex items-center gap-2">
            <Smartphone className="h-4 w-4 text-sky-500" />
            <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
              {t("capture.onboardingTitle")}
            </h2>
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

        <div className="mt-3 space-y-4 overflow-y-auto pr-1">
          {modalErr && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[12px] text-rose-600 dark:text-rose-300">
              {modalErr}
            </div>
          )}

          {/* 本机 Root CA 信任状态面板 */}
          <section className="rounded-xl bg-[var(--glass-subtle)] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--text-primary)]">
                {status.caTrusted ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-amber-500" />
                )}
                <span>{t("capture.desktopCaTitle")}</span>
              </div>
              <span
                className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                  status.caTrusted
                    ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                    : "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                }`}
              >
                {status.caTrusted
                  ? t("capture.caTrusted")
                  : t("capture.caUntrusted")}
              </span>
            </div>

            <div className="mt-2.5 space-y-1 text-[11px] text-[var(--text-secondary)]">
              <div className="flex gap-2">
                <span className="shrink-0 text-[var(--text-muted)]">
                  {t("capture.certPath")}:
                </span>
                <span className="break-all font-mono text-[var(--text-primary)]">
                  {status.caCertPath}
                </span>
              </div>
              <div className="flex gap-2">
                <span className="shrink-0 text-[var(--text-muted)]">
                  {t("capture.fingerprint")}:
                </span>
                <span className="break-all font-mono text-[var(--text-primary)]">
                  {status.caFingerprint}
                </span>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleInstallCA()}
                className="tactile inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-3 py-1.5 text-[12px] font-medium text-white hover:bg-sky-600 disabled:opacity-45"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>{t("capture.installCa")}</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleCopyPEM()}
                className="tactile glass-pill inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--glass-subtle-hover)]"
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

          {/* 移动端扫码与代理配置引导 */}
          <section className="rounded-xl bg-[var(--glass-subtle)] p-3.5">
            <h3 className="text-[13px] font-semibold text-[var(--text-primary)]">
              {t("capture.mobileSectionTitle")}
            </h3>

            {!allowLan && (
              <div className="mt-2.5 flex items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/12 px-3 py-2 text-[12px] text-amber-700 dark:text-amber-300">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>{t("capture.allowLanWarning")}</span>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleAllowLan()}
                  className="shrink-0 rounded-lg bg-amber-500 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-600 disabled:opacity-45"
                >
                  {t("capture.enableAllowLan")}
                </button>
              </div>
            )}

            <div className="mt-3 flex flex-col gap-4 sm:flex-row sm:items-start">
              <div className="flex shrink-0 flex-col items-center justify-center rounded-xl bg-white p-2 shadow-sm">
                {qrDataURL ? (
                  <img
                    src={qrDataURL}
                    alt={info?.url ?? "QR"}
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
                    {info?.url ?? "-"}
                  </div>
                </div>

                <div>
                  <span className="text-[11px] text-[var(--text-muted)]">
                    {t("capture.proxyAddress")}
                  </span>
                  <div className="font-mono text-[12px] font-semibold text-sky-600 dark:text-sky-300">
                    {info?.proxyHost ?? "127.0.0.1"}:
                    {info?.proxyPort || mixedPort}
                  </div>
                </div>

                {info?.lanIps && info.lanIps.length > 0 && (
                  <div>
                    <span className="text-[11px] text-[var(--text-muted)]">
                      {t("capture.lanIps")}
                    </span>
                    <div className="font-mono text-[11px] text-[var(--text-primary)]">
                      {info.lanIps.join(" · ")}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5 border-t border-[var(--glass-divider)] pt-2 text-[11px] leading-relaxed">
                  <p>{t("capture.iosGuide")}</p>
                  <p>{t("capture.androidGuide")}</p>
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
