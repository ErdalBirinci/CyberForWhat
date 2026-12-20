import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "apikeys.manage");
    const id = Number(p.id);
    if (!get("SELECT id FROM api_keys WHERE id = ? AND org_id = ?", id, orgId)) throw new ApiError(404, "API key not found.");
    run("UPDATE api_keys SET revoked_at = ? WHERE id = ?", nowIso(), id);
    audit(orgId, ctx.user!.id, "apikey.revoked", "api_key", id, {}, ctx.ip);
    return { ok: true };
  });
}
