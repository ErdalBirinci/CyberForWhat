import { Suspense } from "react";
import Localized from "@/components/Localized";
import { AuthFallback, LoginForm } from "@/components/auth/AuthForms";
import { pageLocale } from "@/lib/page-utils";
import { redirect } from "next/navigation";
import { getSession } from "@/lib/server-org";

export const dynamic = "force-dynamic";

export default async function LoginPage() {
  const { locale } = await pageLocale();
  const user = await getSession();
  if (user) redirect("/app");
  return (
    <Localized locale={locale}>
      <Suspense fallback={<AuthFallback />}><LoginForm /></Suspense>
    </Localized>
  );
}
