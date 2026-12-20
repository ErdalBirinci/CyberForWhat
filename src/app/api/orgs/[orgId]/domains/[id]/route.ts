import { get, run } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { verifyDomain } from "@/lib/verify";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "targets.verify");
    const id = Number(p.id);
    const rec = get<{ domain: string }>("SELECT domain FROM verified_domains WHERE id = ? AND org_id = ?", id, orgId);
    if (!rec) throw new ApiError(404, "Domain not found.");
    const res = await verifyDomain(orgId, id, ctx.user!.id, ctx.ip);
    return { ok: res.ok, message: res.message };
  });
}

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "settings.manage");
    const id = Number(p.id);
    const rec = get<{ domain: string; status: string }>("SELECT domain, status FROM verified_domains WHERE id = ? AND org_id = ?", id, orgId);
    if (!rec) throw new ApiError(404, "Domain not found.");
    if (rec.status === "verified") throw new ApiError(400, "Revoke verification first or keep the domain record. Verified domains can only be removed after their assets are marked historical.");
    run("DELETE FROM verified_domains WHERE id = ?", id);
    run("UPDATE assets SET ownership_status = 'rejected', scope_status = 'out_of_scope', updated_at = ? WHERE org_id = ? AND asset_type IN ('domain','subdomain') AND (hostname = ? OR hostname LIKE ?)", new Date().toISOString(), orgId, rec.domain, `%.${rec.domain}`);
    audit(orgId, ctx.user!.id, "domain.removed", "verified_domain", id, { domain: rec.domain }, ctx.ip);
    return { ok: true };
  });
}
