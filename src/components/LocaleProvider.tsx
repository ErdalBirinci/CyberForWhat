"use client";

import React, { createContext, useCallback, useContext, useMemo, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { LOCALES, LOCALE_NAMES, type Locale } from "@/i18n";

type Ctx = {
  locale: Locale;
  dict: Record<string, string>;
  t: (key: string, vars?: Record<string, string | number>) => string;
  setLocale: (l: Locale) => void;
  switching: boolean;
};

const LocaleCtx = createContext<Ctx | null>(null);

export function LocaleProvider({ initialLocale, initialDict, children }: { initialLocale: Locale; initialDict: Record<string, string>; children: React.ReactNode }) {
  const router = useRouter();
  const [locale, setLocaleState] = useState<Locale>(initialLocale);
  const [dict, setDict] = useState<Record<string, string>>(initialDict);
  const [pending, startTransition] = useTransition();

  const setLocale = useCallback(
    (l: Locale) => {
      if (l === locale) return;
      // Switch language in place without losing the current workflow.
      document.cookie = `cfw_locale=${l}; path=/; max-age=31536000; samesite=lax`;
      document.documentElement.lang = l;
      fetch(`/api/i18n/${l}`)
        .then((r) => r.json())
        .then((j) => {
          setDict(j.dict);
          setLocaleState(l);
          // Persist preference for signed-in users; ignore errors for anonymous visitors.
          fetch("/api/me", { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ locale: l }) }).catch(() => {});
          startTransition(() => router.refresh());
        })
        .catch(() => {});
    },
    [locale, router]
  );

  const value = useMemo<Ctx>(() => {
    const t = (key: string, vars?: Record<string, string | number>) => {
      let s = dict[key];
      if (s === undefined) s = key;
      if (vars) for (const k of Object.keys(vars)) s = s.replaceAll(`{${k}}`, String(vars[k]));
      return s;
    };
    return { locale, dict, t, setLocale, switching: pending };
  }, [locale, dict, pending, setLocale]);

  return <LocaleCtx.Provider value={value}>{children}</LocaleCtx.Provider>;
}

export function useLocale(): Ctx {
  const ctx = useContext(LocaleCtx);
  if (!ctx) {
    // Fallback so a component never crashes outside the provider (renders the key).
    const t = (k: string) => k;
    return { locale: "en", dict: {}, t, setLocale: () => {}, switching: false };
  }
  return ctx;
}

export function LocaleSwitcher({ compact = false }: { compact?: boolean }) {
  const { locale, setLocale, switching } = useLocale();
  return (
    <label className="inline-flex items-center gap-1.5" aria-label="Language">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="text-cyan-300/80" aria-hidden="true">
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.8 3 2.8 15 0 18M12 3c-2.8 3-2.8 15 0 18" />
      </svg>
      <select
        value={locale}
        onChange={(e) => setLocale(e.target.value as Locale)}
        disabled={switching}
        className={compact ? "bg-transparent text-xs text-slate-300 outline-none border-0" : "cfw-select !w-auto !py-1.5 !px-2 !text-xs"}
        aria-label="Language"
      >
        {LOCALES.map((l) => (
          <option key={l} value={l}>
            {LOCALE_NAMES[l]}
          </option>
        ))}
      </select>
    </label>
  );
}
