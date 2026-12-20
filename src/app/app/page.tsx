import { redirect } from "next/navigation";
import Localized from "@/components/Localized";
import OrgChooser from "@/components/OrgChooser";
import { getSession, listMspAccessOrgs, listUserOrgs } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function AppIndexPage() {
  const user = await getSession();
  if (!user) redirect("/login?next=/app");
  const own = await listUserOrgs(user.id);
  const msp = (await listMspAccessOrgs(user.id)).map((o) => ({ id: o.id, name: o.name, role: "msp_admin", is_demo: 0, plan_id: null as string | null }));
  const all = [...own, ...msp.filter((m) => !own.some((o) => o.id === m.id))];
  if (all.length === 1) redirect(`/app/${all[0].id}`);
  const { locale } = await pageLocale();
  return (
    <Localized locale={locale}>
      <OrgChooser orgs={all} user={{ name: user.name, email: user.email }} />
    </Localized>
  );
}
