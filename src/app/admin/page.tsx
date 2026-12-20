import { redirect } from "next/navigation";
import Localized from "@/components/Localized";
import AdminPanel from "@/components/org/AdminPanel";
import { getSession } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function AdminPage() {
  const user = await getSession();
  if (!user) redirect("/login?next=/admin");
  if (!user.is_platform_admin) redirect("/app");
  const { locale } = await pageLocale();
  return (
    <Localized locale={locale}>
      <AdminPanel userName={`${user.name} · ${user.email}`} />
    </Localized>
  );
}
