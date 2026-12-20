import { LocaleProvider } from "./LocaleProvider";
import { getDict, type Locale } from "@/i18n";

export default function Localized({ locale, children }: { locale: Locale; children: React.ReactNode }) {
  return <LocaleProvider initialLocale={locale} initialDict={getDict(locale)}>{children}</LocaleProvider>;
}
