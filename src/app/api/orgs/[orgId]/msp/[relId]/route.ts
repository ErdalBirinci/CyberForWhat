import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";

type Params = { params: Promise<{ orgId: string; relId: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "assets.read");
    const rel = get<{ id: number; msp_org_id: number; customer_org_id: number; status: string }>("SELECT id, msp_org_id, customer_org_id, status FROM msp_relationships WHERE id = ?", Number(p.relId));
    if (!rel || (rel.customer_org_id !== orgId && rel.msp_org_id !== orgId)) throw new ApiError(404, "Relationship not found.");
    const body = (await req.json().catch(() => ({}))) as { action?: string };
    if (body.action === "approve") {
      if (rel.customer_org_id !== orgId) throw new ApiError(403, "Only the customer organization can approve an MSP link.");
      if (!ctx.can("settings.manage") && ctx.role !== "owner") throw new ApiError(403, "Approving MSP access requires the Organization Owner or Security Administrator role.");
      if (rel.status !== "pending") throw new ApiError(400, "This link is not pending approval.");
      run("UPDATE msp_relationships SET status = 'active', authorized_by = ?, authorized_at = ? WHERE id = ?", ctx.user!.id, nowIso(), rel.id);
      audit(orgId, ctx.user!.id, "msp.link_approved", "msp_relationship", rel.id, { mspOrgId: rel.msp_org_id }, ctx.ip);
      return { ok: true };
    }
    if (body.action === "revoke") {
      if (rel.customer_org_id === orgId) {
        if (!ctx.can("settings.manage") && ctx.role !== "owner") throw new ApiError(403, "Revoking MSP access requires the Organization Owner or Security Administrator role.");
      } else if (!ctx.can("msp.manage")) throw new ApiError(403, "Permission denied.");
      run("UPDATE msp_relationships SET status = 'revoked', revoked_at = ? WHERE id = ?", nowIso(), rel.id);
      audit(orgId, ctx.user!.id, rel.customer_org_id === orgId ? "msp.link_revoked_by_customer" : "msp.link_revoked_by_msp", "msp_relationship", rel.id, { mspOrgId: rel.msp_org_id, customerOrgId: rel.customer_org_id }, ctx.ip);
      return { ok: true };
    }
    throw new ApiError(400, "Unknown action.");
  });
}
