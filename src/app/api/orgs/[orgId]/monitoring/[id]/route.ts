import { get, run, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { computeNextRun } from "@/lib/worker";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "monitoring.manage");
    const s = get<{ id: number; enabled: number; frequency: string; interval_hours: number | null; day_of_week: number | null; hour_utc: number; modules_json: string; next_run_at: string | null }>("SELECT * FROM monitoring_schedules WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!s) throw new ApiError(404, "Schedule not found.");
    const body = (await req.json().catch(() => ({}))) as { enabled?: boolean; frequency?: string; interval_hours?: number; day_of_week?: number; hour_utc?: number; modules?: string[]; name?: string };
    const enabled = body.enabled === undefined ? s.enabled : body.enabled ? 1 : 0;
    const frequency = body.frequency && ["daily", "weekly", "monthly", "custom"].includes(body.frequency) ? body.frequency : s.frequency;
    const interval = frequency === "custom" ? Math.max(1, Math.min(720, Number(body.interval_hours ?? s.interval_hours ?? 24))) : null;
    const dow = body.day_of_week !== undefined ? Number(body.day_of_week) : s.day_of_week;
    const hour = body.hour_utc !== undefined ? Math.max(0, Math.min(23, Number(body.hour_utc))) : s.hour_utc;
    const modules = Array.isArray(body.modules) ? body.modules.filter((m) => ["dns", "tls", "http", "network", "disclosure"].includes(m)) : parseJson<string[]>(s.modules_json, []);
    const next = enabled ? computeNextRun(frequency, interval, dow, hour) : null;
    run("UPDATE monitoring_schedules SET name = COALESCE(?, name), enabled = ?, frequency = ?, interval_hours = ?, day_of_week = ?, hour_utc = ?, modules_json = ?, next_run_at = ? WHERE id = ?", body.name ? String(body.name).slice(0, 100) : null, enabled, frequency, interval, dow, hour, JSON.stringify(modules), next, s.id);
    audit(orgId, ctx.user!.id, "schedule.updated", "monitoring_schedule", s.id, { enabled, frequency }, ctx.ip);
    return { ok: true };
  });
}

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "monitoring.manage");
    const id = Number(p.id);
    if (!get("SELECT id FROM monitoring_schedules WHERE id = ? AND org_id = ?", id, orgId)) throw new ApiError(404, "Schedule not found.");
    run("DELETE FROM monitoring_schedules WHERE id = ?", id);
    audit(orgId, ctx.user!.id, "schedule.deleted", "monitoring_schedule", id, {}, ctx.ip);
    return { ok: true };
  });
}
