import { all, get, run, nowIso, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { computeNextRun, tickScheduler, kickWorker } from "@/lib/worker";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const schedules = all<Record<string, unknown>>("SELECT * FROM monitoring_schedules WHERE org_id = ? ORDER BY id DESC", orgId).map((s) => ({ ...s, modules: parseJson(s.modules_json as string, []) }));
    const events = all("SELECT * FROM monitoring_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", orgId);
    return { schedules, events, entitled: orgEntitlements(orgId).monitoring };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "monitoring.manage");
    const ent = orgEntitlements(orgId);
    if (!ent.monitoring) throw new ApiError(403, "Continuous monitoring requires the Professional or Enterprise / MSP plan.", "plan_limit");
    const body = (await req.json().catch(() => ({}))) as { action?: string; name?: string; frequency?: string; interval_hours?: number; day_of_week?: number; hour_utc?: number; modules?: string[] };
    if (body.action === "run_due") {
      if (!ctx.can("scans.execute")) throw new ApiError(403, "Permission denied.");
      const res = tickScheduler();
      kickWorker();
      return { ok: true, ...res };
    }
    const name = (body.name || "").trim();
    if (name.length < 2 || name.length > 100) throw new ApiError(400, "Schedule name must be 2–100 characters.");
    const frequency = ["daily", "weekly", "monthly", "custom"].includes(String(body.frequency)) ? String(body.frequency) : "weekly";
    const hour = Number.isInteger(body.hour_utc) && Number(body.hour_utc) >= 0 && Number(body.hour_utc) <= 23 ? Number(body.hour_utc) : 2;
    const dow = Number.isInteger(body.day_of_week) && Number(body.day_of_week) >= 0 && Number(body.day_of_week) <= 6 ? Number(body.day_of_week) : null;
    let interval: number | null = null;
    if (frequency === "custom") {
      interval = Number(body.interval_hours);
      if (!Number.isInteger(interval) || interval < 1 || interval > 720) throw new ApiError(400, "Custom interval must be 1–720 hours.");
    }
    const modules = (Array.isArray(body.modules) ? body.modules : ["dns", "tls", "http", "disclosure"]).filter((m) => ent.scanModules.includes(m) && m !== "secrets" && m !== "discovery");
    if (!modules.length) throw new ApiError(400, "Select at least one module included in your plan.");
    const next = computeNextRun(frequency, interval, dow, hour);
    const r = run("INSERT INTO monitoring_schedules (org_id, name, frequency, interval_hours, day_of_week, hour_utc, modules_json, enabled, next_run_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)", orgId, name, frequency, interval, dow, hour, JSON.stringify(modules), next, ctx.user!.id, nowIso());
    audit(orgId, ctx.user!.id, "schedule.created", "monitoring_schedule", r.lastInsertRowid, { name, frequency, next }, ctx.ip);
    return { ok: true, schedule: get("SELECT * FROM monitoring_schedules WHERE id = ?", r.lastInsertRowid) };
  });
}
