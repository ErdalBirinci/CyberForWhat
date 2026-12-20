import { get, run, nowIso, tx } from "@/lib/db";
import { ApiError, json, requireUser, withApi } from "@/lib/api";
import { setOrgPlan } from "@/lib/plans";
import { audit } from "@/lib/audit";

export async function POST(req: Request) {
  return withApi(async () => {
    const ctx = await requireUser(req);
    const body = (await req.json().catch(() => ({}))) as { name?: string };
    const name = (body.name || "").trim();
    if (name.length < 2 || name.length > 120) throw new ApiError(400, "Organization name must be 2–120 characters.");
    const now = nowIso();
    const result = tx(() => {
      const o = run("INSERT INTO organizations (name, default_locale, created_at) VALUES (?, ?, ?)", name, ctx.user.locale || "en", now);
      const orgId = o.lastInsertRowid;
      run("INSERT INTO organization_memberships (org_id, user_id, role, status, created_at) VALUES (?, ?, 'owner', 'active', ?)", orgId, ctx.user.id, now);
      setOrgPlan(orgId, "starter");
      run("INSERT INTO onboarding_progress (org_id, current_step, completed_json, updated_at) VALUES (?, 3, ?, ?)", orgId, JSON.stringify([1, 2, 3]), now);
      return orgId;
    });
    audit(result, ctx.user.id, "org.created", "organization", result, {}, ctx.ip);
    return json({ ok: true, orgId: result });
  });
}

export async function GET(req: Request) {
  return withApi(async () => {
    const ctx = await requireUser(req);
    return { orgs: get("SELECT 1") ? (await import("@/lib/server-org")).listUserOrgs(ctx.user.id) : [] };
  });
}
