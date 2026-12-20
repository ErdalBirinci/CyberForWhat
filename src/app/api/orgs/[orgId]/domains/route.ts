import { all, get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { isValidDomain, isPrivateOrReservedIp, normalizeDomain, randomToken } from "@/lib/util";
import { registerDomainAsset, verificationRecordName, verificationRecordValue } from "@/lib/verify";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const rows = all<Record<string, unknown>>("SELECT * FROM verified_domains WHERE org_id = ? ORDER BY created_at DESC", orgId);
    return { domains: rows.map((r) => ({ ...r, record_name: verificationRecordName(String(r.domain)), record_value: verificationRecordValue(r as never) })) };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const body = (await req.json().catch(() => ({}))) as { domain?: string; method?: string };
    const domain = normalizeDomain(body.domain || "");
    const method = ["dns_txt", "dns_cname", "http"].includes(body.method || "") ? body.method! : "dns_txt";
    if (!isValidDomain(domain)) throw new ApiError(400, "Enter a valid root domain, for example example.com.");
    if (isPrivateOrReservedIp(domain)) throw new ApiError(400, "IP addresses and internal names cannot be registered as domains.");
    if (get("SELECT id FROM verified_domains WHERE org_id = ? AND domain = ?", orgId, domain)) throw new ApiError(409, "This domain is already registered for the organization.");
    const org = get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", orgId);
    if (org?.is_demo) throw new ApiError(400, "This is the fictional demo organization. Create your own organization to register real domains.");
    const ent = orgEntitlements(orgId);
    const count = get<{ c: number }>("SELECT COUNT(*) AS c FROM verified_domains WHERE org_id = ?", orgId)?.c ?? 0;
    if (count >= ent.maxDomains) throw new ApiError(403, `The current plan allows ${ent.maxDomains} verified domain(s). Upgrade the plan to add more.`, "plan_limit");
    const token = "cfw-" + randomToken(12);
    const r = run("INSERT INTO verified_domains (org_id, domain, status, method, token, created_by, created_at) VALUES (?, ?, 'pending', ?, ?, ?, ?)", orgId, domain, method, token, ctx.user!.id, nowIso());
    registerDomainAsset(orgId, domain, ctx.user!.id);
    audit(orgId, ctx.user!.id, "domain.registered", "verified_domain", r.lastInsertRowid, { domain, method }, ctx.ip);
    const rec = get<Record<string, unknown>>("SELECT * FROM verified_domains WHERE id = ?", r.lastInsertRowid)!;
    return { ok: true, domain: { ...rec, record_name: verificationRecordName(domain), record_value: verificationRecordValue(rec as never) } };
  });
}
