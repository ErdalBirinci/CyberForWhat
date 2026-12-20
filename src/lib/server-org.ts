// Server-component helpers for session, locale and organization access.
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { all, get } from "./db";
import { getSessionUser, SESSION_COOKIE } from "./security";
import { hasPermission, type Permission } from "./rbac";
import { normalizeLocale, LOCALE_COOKIE, type Locale } from "@/i18n";
import { audit } from "./audit";

export type SessionUser = { id: number; email: string; name: string; locale: string; is_platform_admin: number; email_verified_at: string | null; mfa_enabled: number };

export async function getSession(): Promise<SessionUser | null> {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE)?.value;
  const u = getSessionUser(token);
  if (!u) return null;
  return { id: u.id, email: u.email, name: u.name, locale: u.locale, is_platform_admin: u.is_platform_admin, email_verified_at: u.email_verified_at, mfa_enabled: u.mfa_enabled };
}

export async function getRequestLocale(user?: SessionUser | null): Promise<Locale> {
  const store = await cookies();
  const c = store.get(LOCALE_COOKIE)?.value;
  if (c) return normalizeLocale(c);
  return normalizeLocale(user?.locale || "en");
}

export type OrgRow = {
  id: number; name: string; legal_name: string | null; trading_name: string | null; reg_number: string | null; country: string | null;
  address: string | null; industry: string | null; company_size: string | null; security_contact: string | null; tech_contact: string | null;
  default_locale: string; settings_json: string; brand_json: string; is_demo: number; suspended_at: string | null; created_at: string;
};

export type OrgAccess = {
  user: SessionUser;
  org: OrgRow;
  role: string;
  viaMsp: boolean;
  mspOrgId: number | null;
  isPlatformAdmin: boolean;
  can: (p: Permission) => boolean;
};

export async function getOrgAccess(orgId: number): Promise<OrgAccess | null> {
  const user = await getSession();
  if (!user) return null;
  const org = get<OrgRow>("SELECT * FROM organizations WHERE id = ?", orgId);
  if (!org) return null;
  const membership = get<{ role: string }>("SELECT role FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active'", orgId, user.id);
  if (membership) {
    if (org.suspended_at && !user.is_platform_admin) return null;
    return { user, org, role: membership.role, viaMsp: false, mspOrgId: null, isPlatformAdmin: !!user.is_platform_admin, can: (p) => hasPermission(membership.role, p) };
  }
  const msp = get<{ msp_org_id: number }>(
    `SELECT m.msp_org_id FROM msp_relationships m JOIN organization_memberships om ON om.org_id = m.msp_org_id AND om.user_id = ? AND om.status = 'active'
     WHERE m.customer_org_id = ? AND m.status = 'active' AND om.role IN ('msp_admin', 'owner')`, user.id, orgId
  );
  if (msp && !org.suspended_at) {
    return { user, org, role: "msp_admin", viaMsp: true, mspOrgId: msp.msp_org_id, isPlatformAdmin: !!user.is_platform_admin, can: (p) => hasPermission("msp_admin", p) };
  }
  if (user.is_platform_admin) {
    return { user, org, role: "platform_admin", viaMsp: false, mspOrgId: null, isPlatformAdmin: true, can: (p) => hasPermission("platform_admin", p) };
  }
  return null;
}

export async function requirePageOrg(orgId: number): Promise<OrgAccess> {
  const user = await getSession();
  if (!user) redirect(`/login?next=${encodeURIComponent(`/app/${orgId}`)}`);
  if (!Number.isInteger(orgId) || orgId <= 0) redirect("/app");
  const access = await getOrgAccess(orgId);
  if (!access) redirect("/app?error=no_access");
  return access;
}

export async function listUserOrgs(userId: number) {
  return all<{ id: number; name: string; role: string; is_demo: number; plan_id: string | null }>(
    `SELECT o.id, o.name, m.role, o.is_demo, s.plan_id FROM organization_memberships m JOIN organizations o ON o.id = m.org_id
     LEFT JOIN subscriptions s ON s.org_id = o.id WHERE m.user_id = ? AND m.status = 'active' ORDER BY o.name`, userId
  );
}

export async function listMspAccessOrgs(userId: number) {
  return all<{ id: number; name: string; msp_org_id: number }>(
    `SELECT o.id, o.name, m.msp_org_id FROM msp_relationships m JOIN organizations o ON o.id = m.customer_org_id
     JOIN organization_memberships om ON om.org_id = m.msp_org_id AND om.user_id = ? AND om.status = 'active'
     WHERE m.status = 'active' AND om.role IN ('msp_admin','owner') AND o.suspended_at IS NULL ORDER BY o.name`, userId
  );
}

export function logPageAccess(access: OrgAccess, perm: Permission | null = null) {
  if (access.isPlatformAdmin && access.role === "platform_admin") audit(access.org.id, access.user.id, "admin.data_access", "organization", access.org.id, { page: "page_view", perm });
  else if (access.viaMsp) audit(access.org.id, access.user.id, "msp.access", "organization", access.org.id, { msp_org_id: access.mspOrgId, page: "page_view" });
}
