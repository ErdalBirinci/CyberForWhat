import Localized from "@/components/Localized";
import { ForgotForm } from "@/components/auth/AuthForms";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function ForgotPage() {
  const { locale } = await pageLocale();
  return <Localized locale={locale}><ForgotForm /></Localized>;
}
