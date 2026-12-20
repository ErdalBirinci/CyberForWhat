import { get, run, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { normalizeLocale } from "@/i18n";
import { getOrgPlan } from "@/lib/plans";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.read");
    const org = get<Record<string, unknown>>("SELECT * FROM organizations WHERE id = ?", orgId)!;
    const { plan } = getOrgPlan(orgId);
    return { org: { ...org, settings_json: undefined, settings: parseJson(org.settings_json as string, {}), brand: parseJson(org.brand_json as string, {}) }, role: ctx.role, planId: plan.id };
  });
}

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "settings.manage");
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const allowed = ["name", "legal_name", "trading_name", "reg_number", "country", "address", "industry", "company_size", "security_contact", "tech_contact"] as const;
    const sets: string[] = [];
    const vals: unknown[] = [];
    for (const k of allowed) {
      if (typeof body[k] === "string") { sets.push(`${k} = ?`); vals.push((body[k] as string).slice(0, 300)); }
    }
    if (typeof body.default_locale === "string") { sets.push("default_locale = ?"); vals.push(normalizeLocale(body.default_locale)); }
    if (body.name !== undefined && String(body.name).trim().length < 2) throw new ApiError(400, "Organization name is too short.");
    const org = get<{ settings_json: string; brand_json: string }>("SELECT settings_json, brand_json FROM organizations WHERE id = ?", orgId)!;
    const settings = parseJson<Record<string, unknown>>(org.settings_json, {});
    if (body.settings && typeof body.settings === "object") {
      const s = body.settings as Record<string, unknown>;
      if (typeof s.ai_enabled === "boolean") settings.ai_enabled = s.ai_enabled;
      if (typeof s.webhook_url === "string") {
        if (s.webhook_url && !/^https:\/\//.test(s.webhook_url)) throw new ApiError(400, "Webhook URL must use HTTPS.");
        settings.webhook_url = s.webhook_url || "";
      }
      if (s.removal_threshold !== undefined) {
        const n = Number(s.removal_threshold);
        if (Number.isInteger(n) && n >= 2 && n <= 10) settings.removal_threshold = n;
      }
      if (s.score_weights && typeof s.score_weights === "object") {
        const w: Record<string, number> = {};
        for (const [k, v] of Object.entries(s.score_weights as Record<string, unknown>)) {
          const n = Number(v);
          if (Number.isFinite(n) && n >= 0 && n <= 100) w[k] = n;
        }
        settings.score_weights = w;
      }
      if (s.dkim_selectors && typeof s.dkim_selectors === "object") {
        const out: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(s.dkim_selectors as Record<string, unknown>)) {
          if (Array.isArray(v)) out[k.toLowerCase()] = v.map((x) => String(x).trim().toLowerCase()).filter((x) => /^[a-z0-9._-]{1,63}$/.test(x)).slice(0, 20);
        }
        settings.dkim_selectors = out;
      }
      if (s.cert_warn_days && typeof s.cert_warn_days === "object") settings.cert_warn_days = s.cert_warn_days;
      sets.push("settings_json = ?"); vals.push(JSON.stringify(settings));
    }
    const brand = parseJson<Record<string, unknown>>(org.brand_json, {});
    if (body.brand && typeof body.brand === "object") {
      const b = body.brand as Record<string, unknown>;
      if (typeof b.report_brand === "string") brand.report_brand = b.report_brand.slice(0, 100);
      if (typeof b.report_footer === "string") brand.report_footer = b.report_footer.slice(0, 200);
      sets.push("brand_json = ?"); vals.push(JSON.stringify(brand));
    }
    if (sets.length) {
      vals.push(orgId);
      run(`UPDATE organizations SET ${sets.join(", ")} WHERE id = ?`, ...vals);
    }
    audit(orgId, ctx.user!.id, "org.updated", "organization", orgId, { fields: sets.map((s) => s.split(" ")[0]) }, ctx.ip);
    return { ok: true };
  });
}
