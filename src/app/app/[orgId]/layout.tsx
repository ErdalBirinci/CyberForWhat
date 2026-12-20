import AppShell from "@/components/AppShell";
import Localized from "@/components/Localized";
import { requirePageOrg, listUserOrgs, listMspAccessOrgs } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";
import { unreadCount } from "@/lib/notify";
import { getOrgPlan } from "@/lib/plans";

export const dynamic = "force-dynamic";

export default async function OrgLayout({ children, params }: { children: React.ReactNode; params: Promise<{ orgId: string }> }) {
  const { orgId: orgIdStr } = await params;
  const orgId = Number(orgIdStr);
  const access = await requirePageOrg(orgId);
  const { locale } = await pageLocale();
  const own = await listUserOrgs(access.user.id);
  const msp = (await listMspAccessOrgs(access.user.id)).map((o) => ({ id: o.id, name: o.name, role: "msp_admin", is_demo: 0, plan_id: null as string | null }));
  const orgs = [...own, ...msp.filter((m) => !own.some((o) => o.id === m.id))];
  const unread = unreadCount(orgId, access.user.id);
  const { plan } = getOrgPlan(orgId);
  return (
    <Localized locale={locale}>
      <AppShell
        org={{ id: access.org.id, name: access.org.name, is_demo: access.org.is_demo, plan_id: plan.id }}
        orgs={orgs}
        user={{ id: access.user.id, name: access.user.name, email: access.user.email, email_verified: !!access.user.email_verified_at, mfa_enabled: !!access.user.mfa_enabled }}
        unread={unread}
        role={access.role}
        viaMsp={access.viaMsp}
        isPlatformAdmin={access.isPlatformAdmin}
      >
        {children}
      </AppShell>
    </Localized>
  );
}
