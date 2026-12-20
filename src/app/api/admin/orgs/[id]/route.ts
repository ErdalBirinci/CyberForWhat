import { get, run, nowIso, setting, setSetting, parseJson } from "@/lib/db";
import { ApiError, requirePlatformAdmin, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { getPlan, setOrgPlan } from "@/lib/plans";

type Params = { params: Promise<{ id: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const ctx = await requirePlatformAdmin(req);
    const orgId = Number((await params).id);
    const org = get<{ id: number; name: string; suspended_at: string | null; settings_json: string }>("SELECT id, name, suspended_at, settings_json FROM organizations WHERE id = ?", orgId);
    if (!org) throw new ApiError(404, "Organization not found.");
    const body = (await req.json().catch(() => ({}))) as { action?: string; planId?: string; notes?: string; reason?: string };
    const now = nowIso();
    if (body.action === "suspend") {
      run("UPDATE organizations SET suspended_at = ? WHERE id = ?", now, orgId);
      audit(orgId, ctx.user.id, "admin.org_suspended", "organization", orgId, { reason: body.reason || "", justification: body.reason || "abuse review" }, ctx.ip);
      return { ok: true };
    }
    if (body.action === "unsuspend") {
      run("UPDATE organizations SET suspended_at = NULL WHERE id = ?", orgId);
      audit(orgId, ctx.user.id, "admin.org_unsuspended", "organization", orgId, { reason: body.reason || "" }, ctx.ip);
      return { ok: true };
    }
    if (body.action === "set_plan") {
      const plan = getPlan(String(body.planId || ""));
      if (!plan) throw new ApiError(400, "Plan not found.");
      setOrgPlan(orgId, plan.id, `Set by platform admin (${ctx.user.email})${body.notes ? `: ${body.notes}` : ""}`);
      audit(orgId, ctx.user.id, "admin.plan_changed", "organization", orgId, { planId: plan.id, notes: body.notes || "" }, ctx.ip);
      return { ok: true };
    }
    if (body.action === "update_settings") {
      // Merge select non-sensitive org settings (AI toggle) with justification
      const s = parseJson<Record<string, unknown>>(org.settings_json, {});
      const b = body as unknown as { ai_enabled?: boolean; justification?: string };
      if (typeof b.ai_enabled === "boolean") s.ai_enabled = b.ai_enabled;
      run("UPDATE organizations SET settings_json = ? WHERE id = ?", JSON.stringify(s), orgId);
      audit(orgId, ctx.user.id, "admin.org_settings_changed", "organization", orgId, { justification: b.justification || "" }, ctx.ip);
      return { ok: true };
    }
    throw new ApiError(400, "Unknown action.");
  });
}

void setting; void setSetting;
