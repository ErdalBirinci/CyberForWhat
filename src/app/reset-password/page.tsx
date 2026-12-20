import { Suspense } from "react";
import Localized from "@/components/Localized";
import { AuthFallback, ResetForm } from "@/components/auth/AuthForms";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function ResetPage() {
  const { locale } = await pageLocale();
  return <Localized locale={locale}><Suspense fallback={<AuthFallback />}><ResetForm /></Suspense></Localized>;
}
