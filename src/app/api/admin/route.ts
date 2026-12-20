import { get, run, nowIso, setSetting, parseJson } from "@/lib/db";
import { ApiError, requirePlatformAdmin, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { getPlan, setOrgPlan } from "@/lib/plans";

// Consolidated admin actions: PATCH /api/admin  { target: 'user'|'plan'|'settings', ... }
export async function PATCH(req: Request) {
  return withApi(async () => {
    const admin = await requirePlatformAdmin(req);
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const target = String(body.target || "");
    const now = nowIso();

    if (target === "user") {
      const userId = Number(body.id);
      const user = get<{ id: number; email: string; is_platform_admin: number }>("SELECT id, email, is_platform_admin FROM users WHERE id = ?", userId);
      if (!user) throw new ApiError(404, "User not found.");
      const action = String(body.action || "");
      if (action === "lock") { run("UPDATE users SET locked_until = ? WHERE id = ?", new Date(Date.now() + 24 * 3600000).toISOString(), userId); }
      else if (action === "unlock") { run("UPDATE users SET locked_until = NULL, failed_attempts = 0 WHERE id = ?", userId); }
      else if (action === "make_admin") { run("UPDATE users SET is_platform_admin = 1 WHERE id = ?", userId); }
      else if (action === "remove_admin") {
        if (userId === admin.user.id) throw new ApiError(400, "You cannot remove your own platform admin role.");
        run("UPDATE users SET is_platform_admin = 0 WHERE id = ?", userId);
      } else throw new ApiError(400, "Unknown user action.");
      audit(null, admin.user.id, `admin.user_${action}`, "user", userId, { email: user.email, justification: body.reason || "" }, admin.ip);
      return { ok: true };
    }

    if (target === "plan") {
      const planId = String(body.id || "");
      if (planId === "new") {
        const p = body.plan as { id?: string; name?: string; price_month?: number; price_year?: number; limits?: unknown; features?: unknown };
        const id = String(p.id || "").trim().toLowerCase();
        if (!/^[a-z0-9_-]{2,30}$/.test(id)) throw new ApiError(400, "Plan ID must use lowercase letters, digits, - or _.");
        if (!p.name || !p.limits) throw new ApiError(400, "Plan name and limits are required.");
        if (get("SELECT id FROM plans WHERE id = ?", id)) throw new ApiError(409, "Plan ID already exists.");
        run("INSERT INTO plans (id, name, price_month, price_year, currency, limits_json, features_json, sort, active, updated_at) VALUES (?, ?, ?, ?, 'EUR', ?, ?, 10, 1, ?)", id, String(p.name), Number(p.price_month) || 0, Number(p.price_year) || 0, JSON.stringify(p.limits), JSON.stringify(p.features || []), now);
        audit(null, admin.user.id, "admin.plan_created", "plan", id, { justification: body.reason || "" }, admin.ip);
        return { ok: true };
      }
      const existing = getPlan(planId);
      if (!existing) throw new ApiError(404, "Plan not found.");
      const p = (body.plan || {}) as { name?: string; price_month?: number; price_year?: number; limits?: Record<string, unknown>; features?: unknown[]; active?: boolean; sort?: number };
      const limits = { ...existing.limits, ...(p.limits || {}) };
      run("UPDATE plans SET name = ?, price_month = ?, price_year = ?, limits_json = ?, features_json = ?, active = ?, sort = ?, updated_at = ? WHERE id = ?",
        p.name || existing.name, p.price_month !== undefined ? Number(p.price_month) : existing.price_month, p.price_year !== undefined ? Number(p.price_year) : existing.price_year,
        JSON.stringify(limits), JSON.stringify(p.features || existing.features), p.active === false ? 0 : p.active === true ? 1 : existing.active, p.sort !== undefined ? Number(p.sort) : existing.sort, now, planId);
      audit(null, admin.user.id, "admin.plan_updated", "plan", planId, { justification: body.reason || "" }, admin.ip);
      return { ok: true };
    }

    if (target === "settings") {
      const s = body.settings as Record<string, unknown> | undefined;
      if (!s || typeof s !== "object") throw new ApiError(400, "Settings object is required.");
      if (s.kill_switch !== undefined) setSetting("scan_kill_switch", s.kill_switch ? "1" : "0");
      if (s.max_concurrent_jobs !== undefined) {
        const n = Number(s.max_concurrent_jobs);
        if (!Number.isInteger(n) || n < 1 || n > 16) throw new ApiError(400, "max_concurrent_jobs must be 1–16.");
        setSetting("max_concurrent_jobs", String(n));
      }
      if (s.asset_removal_threshold !== undefined) {
        const n = Number(s.asset_removal_threshold);
        if (!Number.isInteger(n) || n < 2 || n > 10) throw new ApiError(400, "asset_removal_threshold must be 2–10.");
        setSetting("asset_removal_threshold", String(n));
      }
      if (s.default_score_weights !== undefined) {
        const w = s.default_score_weights as Record<string, unknown>;
        if (typeof w !== "object") throw new ApiError(400, "default_score_weights must be an object.");
        const clean: Record<string, number> = {};
        for (const [k, v] of Object.entries(w)) { const n = Number(v); if (Number.isFinite(n) && n >= 0 && n <= 100) clean[k] = n; }
        setSetting("default_score_weights", JSON.stringify(clean));
      }
      if (s.payment_provider !== undefined) setSetting("payment_provider", s.payment_provider === "stripe" ? "stripe" : "not_configured");
      audit(null, admin.user.id, "admin.settings_updated", "settings", null, { keys: Object.keys(s), justification: body.reason || "" }, admin.ip);
      return { ok: true };
    }

    if (target === "org_plan") {
      const orgId = Number(body.orgId);
      const plan = getPlan(String(body.planId || ""));
      if (!get("SELECT id FROM organizations WHERE id = ?", orgId)) throw new ApiError(404, "Organization not found.");
      if (!plan) throw new ApiError(400, "Plan not found.");
      setOrgPlan(orgId, plan.id, `Set by platform admin (${admin.user.email})`);
      audit(orgId, admin.user.id, "admin.plan_changed", "organization", orgId, { planId: plan.id, justification: body.reason || "" }, admin.ip);
      return { ok: true };
    }

    throw new ApiError(400, "Unknown admin target.");
  });
}

void parseJson;
