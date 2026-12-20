import { Suspense } from "react";
import Localized from "@/components/Localized";
import { AuthFallback, VerifyEmailForm } from "@/components/auth/AuthForms";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function VerifyEmailPage() {
  const { locale } = await pageLocale();
  return <Localized locale={locale}><Suspense fallback={<AuthFallback />}><VerifyEmailForm /></Suspense></Localized>;
}
