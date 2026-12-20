import type { Metadata, Viewport } from "next";
import { cookies } from "next/headers";
import "./globals.css";
import { normalizeLocale, LOCALE_COOKIE } from "@/i18n";

export const metadata: Metadata = {
  title: "CyberForWhat — External Attack Surface Management",
  description: "Discover internet-facing assets, identify security exposures, monitor changes, and turn external attack surface intelligence into actionable cybersecurity improvements.",
  applicationName: "CyberForWhat",
};

export const viewport: Viewport = {
  themeColor: "#04080f",
  width: "device-width",
  initialScale: 1,
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const store = await cookies();
  const locale = normalizeLocale(store.get(LOCALE_COOKIE)?.value);
  return (
    <html lang={locale} suppressHydrationWarning>
      <body>
        <div className="cfw-bg" aria-hidden="true" />
        <div className="cfw-grid" aria-hidden="true" />
        {children}
      </body>
    </html>
  );
}
