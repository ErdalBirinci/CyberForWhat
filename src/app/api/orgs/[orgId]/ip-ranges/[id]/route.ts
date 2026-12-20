import { get, run } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { approveIpRange } from "@/lib/verify";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "targets.verify");
    const id = Number(p.id);
    const body = (await req.json().catch(() => ({}))) as { action?: string; authorization_doc?: string };
    if (body.action === "approve") {
      if (body.authorization_doc) run("UPDATE authorized_ip_ranges SET authorization_doc = ? WHERE id = ? AND org_id = ?", String(body.authorization_doc).slice(0, 300), id, orgId);
      const res = approveIpRange(orgId, id, ctx.user!.id, ctx.ip);
      if (!res.ok) throw new ApiError(400, res.message);
      return { ok: true, message: res.message };
    }
    if (body.action === "revoke") {
      run("UPDATE authorized_ip_ranges SET status = 'revoked' WHERE id = ? AND org_id = ?", id, orgId);
      audit(orgId, ctx.user!.id, "iprange.revoked", "authorized_ip_range", id, {}, ctx.ip);
      return { ok: true };
    }
    throw new ApiError(400, "Unknown action.");
  });
}

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "settings.manage");
    const id = Number(p.id);
    if (!get("SELECT id FROM authorized_ip_ranges WHERE id = ? AND org_id = ?", id, orgId)) throw new ApiError(404, "Range not found.");
    run("DELETE FROM authorized_ip_ranges WHERE id = ?", id);
    audit(orgId, ctx.user!.id, "iprange.removed", "authorized_ip_range", id, {}, ctx.ip);
    return { ok: true };
  });
}
