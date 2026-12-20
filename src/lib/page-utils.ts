import { cookies } from "next/headers";
import { normalizeLocale, LOCALE_COOKIE, translator } from "@/i18n";
import { getSession } from "./server-org";

export async function pageLocale(): Promise<{ locale: ReturnType<typeof normalizeLocale>; t: ReturnType<typeof translator> }> {
  const store = await cookies();
  const user = await getSession().catch(() => null);
  const locale = normalizeLocale(store.get(LOCALE_COOKIE)?.value || user?.locale || "en");
  return { locale, t: translator(locale) };
}
