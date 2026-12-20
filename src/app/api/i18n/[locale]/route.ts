import { NextResponse } from "next/server";
import { getDict, normalizeLocale, LOCALES, LOCALE_NAMES } from "@/i18n";

export async function GET(_req: Request, ctx: { params: Promise<{ locale: string }> }) {
  const { locale } = await ctx.params;
  const loc = normalizeLocale(locale);
  return NextResponse.json({ locale: loc, dict: getDict(loc), locales: LOCALES.map((l) => ({ code: l, name: LOCALE_NAMES[l] })) }, { headers: { "Cache-Control": "public, max-age=300" } });
}
