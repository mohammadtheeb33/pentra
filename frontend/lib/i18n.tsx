"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { ar } from "@/lib/messages-ar";

export type Locale = "en" | "ar";
export type Vars = Record<string, string | number>;
export type Translate = (key: string, vars?: Vars) => string;

/** English text is the key; Arabic comes from the dictionary, English is the fallback. */
export function translate(locale: Locale, key: string, vars?: Vars): string {
  const template = locale === "ar" ? ar[key] ?? key : key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match));
}

type I18nValue = { locale: Locale; dir: "ltr" | "rtl"; setLocale: (locale: Locale) => void; t: Translate };

const I18nContext = createContext<I18nValue>({
  locale: "en",
  dir: "ltr",
  setLocale: () => {},
  t: (key, vars) => translate("en", key, vars),
});

const STORAGE_KEY = "adis-locale";

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>("en");
  useEffect(() => {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored === "ar" || stored === "en") setLocaleState(stored);
    } catch {
      // Storage unavailable (private mode): stay in English.
    }
  }, []);
  useEffect(() => {
    document.documentElement.lang = locale;
    document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
  }, [locale]);
  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* not persisted */ }
  }, []);
  const t = useCallback<Translate>((key, vars) => translate(locale, key, vars), [locale]);
  const value = useMemo<I18nValue>(() => ({ locale, dir: locale === "ar" ? "rtl" : "ltr", setLocale, t }), [locale, setLocale, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export const useI18n = (): I18nValue => useContext(I18nContext);
