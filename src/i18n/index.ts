import en from "./en";
import fi from "./fi";
import sv from "./sv";
import de from "./de";
import fr from "./fr";
import es from "./es";
import tr from "./tr";

export const LOCALES = ["en", "fi", "sv", "de", "fr", "es", "tr"] as const;
export type Locale = (typeof LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_COOKIE = "cfw_locale";

export const LOCALE_NAMES: Record<Locale, string> = {
  en: "English",
  fi: "Suomi",
  sv: "Svenska",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  tr: "Türkçe",
};

const DICTS: Record<Locale, Record<string, string>> = { en, fi, sv, de, fr, es, tr };

export function normalizeLocale(l: string | null | undefined): Locale {
  if (l && (LOCALES as readonly string[]).includes(l)) return l as Locale;
  return DEFAULT_LOCALE;
}

export function getDict(locale: string): Record<string, string> {
  const loc = normalizeLocale(locale);
  return loc === "en" ? en : { ...en, ...DICTS[loc] };
}

export function translator(locale: string) {
  const d = getDict(locale);
  return (key: string, vars?: Record<string, string | number>): string => {
    let s = d[key];
    if (s === undefined) s = en[key] ?? key;
    if (vars) for (const k of Object.keys(vars)) s = s.replaceAll(`{${k}}`, String(vars[k]));
    return s;
  };
}

export type TFunc = ReturnType<typeof translator>;
