import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { canManageRole, ROLE_PERMISSIONS } from "@/lib/rbac";

type Params = { params: Promise<{ orgId: string; memberId: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "users.manage");
    const m = get<{ id: number; user_id: number | null; role: string; status: string }>("SELECT id, user_id, role, status FROM organization_memberships WHERE id = ? AND org_id = ?", Number(p.memberId), orgId);
    if (!m) throw new ApiError(404, "Member not found.");
    const body = (await req.json().catch(() => ({}))) as { role?: string };
    const role = String(body.role || "");
    if (!ROLE_PERMISSIONS[role] || role === "platform_admin" || role === "msp_admin") throw new ApiError(400, "Invalid role.");
    if (!canManageRole(ctx.role, m.role) || !canManageRole(ctx.role, role)) throw new ApiError(403, "You cannot change this role.");
    if (m.role === "owner" && role !== "owner") {
      const owners = get<{ c: number }>("SELECT COUNT(*) AS c FROM organization_memberships WHERE org_id = ? AND role = 'owner' AND status = 'active'", orgId)?.c ?? 0;
      if (owners <= 1) throw new ApiError(400, "The organization must keep at least one owner.");
    }
    run("UPDATE organization_memberships SET role = ? WHERE id = ?", role, m.id);
    audit(orgId, ctx.user!.id, "member.role_changed", "membership", m.id, { from: m.role, to: role }, ctx.ip);
    return { ok: true };
  });
}

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "users.manage");
    const m = get<{ id: number; user_id: number | null; role: string }>("SELECT id, user_id, role FROM organization_memberships WHERE id = ? AND org_id = ?", Number(p.memberId), orgId);
    if (!m) throw new ApiError(404, "Member not found.");
    if (!canManageRole(ctx.role, m.role)) throw new ApiError(403, "You cannot remove this member.");
    if (m.user_id === ctx.user!.id) throw new ApiError(400, "You cannot remove yourself. Ask another owner.");
    if (m.role === "owner") {
      const owners = get<{ c: number }>("SELECT COUNT(*) AS c FROM organization_memberships WHERE org_id = ? AND role = 'owner' AND status = 'active'", orgId)?.c ?? 0;
      if (owners <= 1) throw new ApiError(400, "The organization must keep at least one owner.");
    }
    run("DELETE FROM organization_memberships WHERE id = ?", m.id);
    audit(orgId, ctx.user!.id, "member.removed", "membership", m.id, { role: m.role }, ctx.ip);
    return { ok: true };
  });
}
