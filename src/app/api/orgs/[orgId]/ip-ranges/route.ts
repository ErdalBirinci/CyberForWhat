import { all, get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { normalizeCidr } from "@/lib/verify";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    return { ranges: all("SELECT * FROM authorized_ip_ranges WHERE org_id = ? ORDER BY created_at DESC", orgId) };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const body = (await req.json().catch(() => ({}))) as { cidr?: string; label?: string; authorization_doc?: string };
    const cidr = normalizeCidr(body.cidr || "");
    if (!cidr) throw new ApiError(400, "Enter a public IPv4 CIDR between /16 and /32 (for example 203.0.113.0/28). Private and reserved ranges are not allowed.");
    if (get("SELECT id FROM authorized_ip_ranges WHERE org_id = ? AND cidr = ?", orgId, cidr)) throw new ApiError(409, "This IP range is already registered.");
    const ent = orgEntitlements(orgId);
    if (!ent.networkScan) throw new ApiError(403, "Network exposure assessment is not included in the current plan.", "plan_limit");
    const count = get<{ c: number }>("SELECT COUNT(*) AS c FROM authorized_ip_ranges WHERE org_id = ?", orgId)?.c ?? 0;
    if (count >= ent.maxVerifiedIps) throw new ApiError(403, `The current plan allows ${ent.maxVerifiedIps} authorized IP range(s).`, "plan_limit");
    const doc = (body.authorization_doc || "").trim();
    const r = run("INSERT INTO authorized_ip_ranges (org_id, cidr, label, authorization_doc, status, created_by, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)", orgId, cidr, (body.label || "").slice(0, 120) || null, doc || null, ctx.user!.id, nowIso());
    audit(orgId, ctx.user!.id, "iprange.registered", "authorized_ip_range", r.lastInsertRowid, { cidr }, ctx.ip);
    return { ok: true, range: get("SELECT * FROM authorized_ip_ranges WHERE id = ?", r.lastInsertRowid) };
  });
}
