import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { en, type MessageKey, type Messages } from "./en";
import { zh } from "./zh";

export type Locale = "zh" | "en";
export type LocalePref = "system" | Locale;

export type { MessageKey };

const STORAGE_KEY = "kite.locale";

const CATALOGS: Record<Locale, Messages> = {
  zh,
  en,
};

/** 检测系统语言，zh 开头返回中文，其余默认英文。 */
function detectSystemLocale(): Locale {
  if (typeof navigator === "undefined") {
    return "en";
  }
  const lang = (
    navigator.language ||
    navigator.languages?.[0] ||
    ""
  ).toLowerCase();
  return lang.startsWith("zh") ? "zh" : "en";
}

/** 校验并规范化外部传入的语言偏好值。 */
export function normalizeLocalePref(raw: string | undefined): LocalePref {
  if (raw === "zh" || raw === "en" || raw === "system") {
    return raw;
  }
  return "system";
}

/** 从 localStorage 读取持久化的语言偏好，缺失或非法时回退到 system。 */
function readSavedLocalePref(): LocalePref {
  try {
    return normalizeLocalePref(
      window.localStorage.getItem(STORAGE_KEY) ?? undefined,
    );
  } catch {
    return "system";
  }
}

interface I18nContextValue {
  locale: Locale;
  localePref: LocalePref;
  setLocalePref: (pref: LocalePref) => void;
  t: (key: MessageKey, params?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

/** 提供全局中英文切换与系统语言自动跟随能力。 */
export function I18nProvider({ children }: { children: ReactNode }) {
  const [localePref, setLocalePrefState] =
    useState<LocalePref>(readSavedLocalePref);
  const [systemLocale, setSystemLocale] = useState<Locale>(detectSystemLocale);

  useEffect(() => {
    const handleLanguageChange = () => {
      setSystemLocale(detectSystemLocale());
    };
    window.addEventListener("languagechange", handleLanguageChange);
    return () => {
      window.removeEventListener("languagechange", handleLanguageChange);
    };
  }, []);

  const locale: Locale = localePref === "system" ? systemLocale : localePref;

  useEffect(() => {
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
  }, [locale]);

  const setLocalePref = useCallback((pref: LocalePref) => {
    setLocalePrefState(pref);
    try {
      window.localStorage.setItem(STORAGE_KEY, pref);
    } catch {
      // 忽略存储写入异常，保证当前会话切换生效
    }
  }, []);

  const t = useCallback(
    (key: MessageKey, params?: Record<string, string | number>): string => {
      let text = CATALOGS[locale][key];
      if (!params) {
        return text;
      }
      for (const [name, value] of Object.entries(params)) {
        text = text.replaceAll(`{${name}}`, String(value));
      }
      return text;
    },
    [locale],
  );

  const value = useMemo<I18nContextValue>(
    () => ({ locale, localePref, setLocalePref, t }),
    [locale, localePref, setLocalePref, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** 读取当前语言上下文与翻译函数。 */
export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return ctx;
}

/** 按当前语言格式化订阅格式显示名。 */
export function formatSubscriptionFormat(
  format: string | undefined,
  t: I18nContextValue["t"],
): string {
  if (!format) {
    return "—";
  }
  switch (format.toLowerCase()) {
    case "auto":
      return t("format.auto");
    case "clash":
      return t("format.clash");
    case "ss-url":
      return t("format.ss-url");
    case "ss-url-b64":
      return t("format.ss-url-b64");
    case "singbox":
    case "sing-box":
      return t("format.singbox");
    default:
      return format;
  }
}

/** 按当前语言格式化策略组类型徽章。 */
export function formatPolicyGroupType(
  rawType: string,
  t: I18nContextValue["t"],
): string {
  switch (rawType.toLowerCase()) {
    case "selector":
    case "select":
      return t("groupType.selector");
    case "urltest":
    case "url-test":
      return t("groupType.urltest");
    case "fallback":
      return t("groupType.fallback");
    case "loadbalance":
    case "load-balance":
      return t("groupType.loadbalance");
    case "direct":
      return t("groupType.direct");
    case "block":
      return t("groupType.block");
    default:
      return rawType;
  }
}
