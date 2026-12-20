import { all, get, run, nowIso, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { kickWorker } from "@/lib/worker";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    await requireOrg(req, orgId, "scans.read");
    const job = get<Record<string, unknown>>(
      "SELECT sj.*, a.hostname AS asset_hostname, sp.name AS profile_name FROM scan_jobs sj LEFT JOIN assets a ON a.id = sj.asset_id LEFT JOIN scan_profiles sp ON sp.id = sj.profile_id WHERE sj.id = ? AND sj.org_id = ?", Number(p.id), orgId
    );
    if (!job) throw new ApiError(404, "Scan not found.");
    const results = all<Record<string, unknown>>("SELECT id, module, check_name, status, summary, details_json, created_at FROM scan_results WHERE scan_job_id = ? ORDER BY id", job.id);
    return {
      job: { ...job, logs: parseJson(job.logs_json as string, []), summary: parseJson(job.summary_json as string, {}), modules: parseJson(job.modules_json as string, []) },
      results: results.map((r) => ({ ...r, details: parseJson(r.details_json as string, {}) })),
    };
  });
}

export async function POST(req: Request, { params }: Params) {
  // Actions: cancel, retry
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const body = (await req.json().catch(() => ({}))) as { action?: string };
    const job = get<{ id: number; status: string; target: string; attempts: number; max_attempts: number }>("SELECT id, status, target, attempts, max_attempts FROM scan_jobs WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!job) throw new ApiError(404, "Scan not found.");
    if (body.action === "cancel") {
      const ctx = await requireOrg(req, orgId, "scans.create");
      if (["completed", "failed", "cancelled"].includes(job.status)) throw new ApiError(400, "This scan has already finished.");
      if (job.status === "running") run("UPDATE scan_jobs SET cancel_requested = 1, phase = 'cancelling' WHERE id = ?", job.id);
      else run("UPDATE scan_jobs SET status = 'cancelled', cancel_requested = 1, finished_at = ?, error = 'Cancelled by user.' WHERE id = ?", nowIso(), job.id);
      audit(orgId, ctx.user!.id, "scan.cancelled", "scan_job", job.id, {}, ctx.ip);
      return { ok: true };
    }
    if (body.action === "retry") {
      const ctx = await requireOrg(req, orgId, "scans.execute");
      if (!["failed", "cancelled", "partially_completed"].includes(job.status)) throw new ApiError(400, "Only failed, cancelled or partially completed scans can be retried.");
      const ent = (await import("@/lib/plans")).orgEntitlements(orgId);
      const used = get<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE org_id = ? AND created_at >= ?", orgId, (await import("@/lib/plans")).monthStartIso())?.c ?? 0;
      if (used > ent.maxScansPerMonth) throw new ApiError(403, "Monthly scan quota reached.", "plan_limit");
      run("UPDATE scan_jobs SET status = 'queued', cancel_requested = 0, error = NULL, finished_at = NULL, started_at = NULL, progress = 0, phase = NULL WHERE id = ?", job.id);
      audit(orgId, ctx.user!.id, "scan.retried", "scan_job", job.id, {}, ctx.ip);
      kickWorker();
      return { ok: true };
    }
    throw new ApiError(400, "Unknown action.");
  });
}
