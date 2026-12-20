import { all, get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { canManageRole, ROLE_PERMISSIONS } from "@/lib/rbac";
import { orgEntitlements } from "@/lib/plans";
import { queueEmail } from "@/lib/security";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const members = all<{ membership_id: number; user_id: number | null; name: string | null; email: string | null; role: string; status: string; created_at: string }>(
      `SELECT m.id AS membership_id, m.user_id, u.name, COALESCE(u.email, m.invited_email) AS email, m.role, m.status, m.created_at
       FROM organization_memberships m LEFT JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.id ASC`, orgId
    );
    return { members, roles: Object.keys(ROLE_PERMISSIONS).filter((r) => !["platform_admin", "msp_admin"].includes(r)) };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "users.manage");
    const body = (await req.json().catch(() => ({}))) as { email?: string; role?: string };
    const email = (body.email || "").trim().toLowerCase();
    const role = String(body.role || "analyst");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ApiError(400, "Enter a valid email address.");
    if (!ROLE_PERMISSIONS[role] || role === "platform_admin" || role === "msp_admin") throw new ApiError(400, "Invalid role.");
    if (!canManageRole(ctx.role, role)) throw new ApiError(403, "You cannot assign this role.");
    const ent = orgEntitlements(orgId);
    const count = get<{ c: number }>("SELECT COUNT(*) AS c FROM organization_memberships WHERE org_id = ?", orgId)?.c ?? 0;
    if (count >= ent.maxMembers) throw new ApiError(403, `The current plan allows ${ent.maxMembers} team member(s).`, "plan_limit");
    const user = get<{ id: number }>("SELECT id FROM users WHERE email = ?", email);
    if (user) {
      if (get("SELECT id FROM organization_memberships WHERE org_id = ? AND user_id = ?", orgId, user.id)) throw new ApiError(409, "This user is already a member.");
      const r = run("INSERT INTO organization_memberships (org_id, user_id, role, status, invited_by, created_at) VALUES (?, ?, ?, 'active', ?, ?)", orgId, user.id, role, ctx.user!.id, nowIso());
      audit(orgId, ctx.user!.id, "member.added", "membership", r.lastInsertRowid, { email, role }, ctx.ip);
      return { ok: true, message: "Member added to the organization." };
    }
    if (get("SELECT id FROM organization_memberships WHERE org_id = ? AND invited_email = ?", orgId, email)) throw new ApiError(409, "An invitation for this email already exists.");
    const r = run("INSERT INTO organization_memberships (org_id, user_id, invited_email, role, status, invited_by, created_at) VALUES (?, NULL, ?, ?, 'invited', ?, ?)", orgId, email, role, ctx.user!.id, nowIso());
    queueEmail(email, "You are invited to CyberForWhat", `You have been invited to join an organization on CyberForWhat with the role ${role}. Register with this email address to accept.`);
    audit(orgId, ctx.user!.id, "member.invited", "membership", r.lastInsertRowid, { email, role }, ctx.ip);
    return { ok: true, message: "Invitation created. The user joins automatically after registering or signing in with this email." };
  });
}
