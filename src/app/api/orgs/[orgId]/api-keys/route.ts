import { all, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { sha256 } from "@/lib/security";
import { randomToken } from "@/lib/util";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "apikeys.manage");
    return { keys: all("SELECT id, name, key_prefix, scopes_json, created_at, last_used_at, revoked_at FROM api_keys WHERE org_id = ? ORDER BY id DESC", orgId), entitled: orgEntitlements(orgId).apiAccess };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "apikeys.manage");
    if (!orgEntitlements(orgId).apiAccess) throw new ApiError(403, "API access requires the Enterprise / MSP plan.", "plan_limit");
    const body = (await req.json().catch(() => ({}))) as { name?: string };
    const name = (body.name || "").trim();
    if (name.length < 2 || name.length > 80) throw new ApiError(400, "Key name must be 2–80 characters.");
    const raw = `cfw_${randomToken(24)}`;
    const prefix = raw.slice(0, 12);
    const r = run("INSERT INTO api_keys (org_id, name, key_prefix, key_hash, scopes_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", orgId, name, prefix, sha256(raw), JSON.stringify(["read"]), ctx.user!.id, nowIso());
    audit(orgId, ctx.user!.id, "apikey.created", "api_key", r.lastInsertRowid, { name, prefix }, ctx.ip);
    return { ok: true, key: raw, id: r.lastInsertRowid, note: "Copy this key now. It is shown only once." };
  });
}
