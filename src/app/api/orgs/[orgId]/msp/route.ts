import { all, get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const asMsp = all<{ id: number; customer_org_id: number; name: string; status: string; created_at: string; authorized_at: string | null }>(
      "SELECT r.id, r.customer_org_id, o.name, r.status, r.created_at, r.authorized_at FROM msp_relationships r JOIN organizations o ON o.id = r.customer_org_id WHERE r.msp_org_id = ? ORDER BY r.id DESC", orgId
    );
    const asCustomer = all<{ id: number; msp_org_id: number; name: string; status: string; created_at: string; authorized_at: string | null }>(
      "SELECT r.id, r.msp_org_id, o.name, r.status, r.created_at, r.authorized_at FROM msp_relationships r JOIN organizations o ON o.id = r.msp_org_id WHERE r.customer_org_id = ? ORDER BY r.id DESC", orgId
    );
    return { asMsp, asCustomer, entitled: orgEntitlements(orgId).msp };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "msp.manage");
    if (!orgEntitlements(orgId).msp) throw new ApiError(403, "The MSP workspace requires the Enterprise / MSP plan.", "plan_limit");
    const body = (await req.json().catch(() => ({}))) as { customerOrgId?: number };
    const customerId = Number(body.customerOrgId);
    if (!Number.isInteger(customerId) || customerId === orgId) throw new ApiError(400, "Enter a valid customer organization ID (different from this organization).");
    const customer = get<{ id: number; name: string }>("SELECT id, name FROM organizations WHERE id = ?", customerId);
    if (!customer) throw new ApiError(404, "Customer organization not found.");
    if (get("SELECT id FROM msp_relationships WHERE msp_org_id = ? AND customer_org_id = ?", orgId, customerId)) throw new ApiError(409, "A link with this organization already exists.");
    const r = run("INSERT INTO msp_relationships (msp_org_id, customer_org_id, status, created_by, created_at) VALUES (?, ?, 'pending', ?, ?)", orgId, customerId, ctx.user!.id, nowIso());
    audit(orgId, ctx.user!.id, "msp.link_requested", "msp_relationship", r.lastInsertRowid, { customerOrgId: customerId }, ctx.ip);
    audit(customerId, ctx.user!.id, "msp.link_requested", "msp_relationship", r.lastInsertRowid, { mspOrgId: orgId }, ctx.ip);
    return { ok: true, message: "Link requested. The customer organization must approve it before the MSP can access its workspace." };
  });
}
