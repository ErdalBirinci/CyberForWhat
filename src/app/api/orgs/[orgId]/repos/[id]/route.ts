import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { parseRepoUrl, verifyRepoOwnership } from "@/lib/scanners/secrets";
import { kickWorker } from "@/lib/worker";
import { monthStartIso } from "@/lib/plans";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const repo = get<{ id: number; url: string; status: string; verify_token: string | null; provider: string }>("SELECT id, url, status, verify_token, provider FROM repositories WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!repo) throw new ApiError(404, "Repository not found.");
    const body = (await req.json().catch(() => ({}))) as { action?: string };
    if (body.action === "verify") {
      if (!ctx.can("targets.verify") && ctx.role !== "owner") throw new ApiError(403, "Verifying repository ownership requires targets.verify permission.");
      const ref = parseRepoUrl(repo.url);
      if (!ref || !repo.verify_token) throw new ApiError(400, "Repository URL or verification token is invalid.");
      const res = await verifyRepoOwnership(ref, repo.verify_token);
      run("UPDATE repositories SET status = ?, verification_note = ?, verified_at = ?, verified_by = ? WHERE id = ?", res.ok ? "verified" : "pending", res.note, res.ok ? nowIso() : null, res.ok ? ctx.user!.id : null, repo.id);
      if (res.ok) audit(orgId, ctx.user!.id, "repo.verified", "repository", repo.id, { url: repo.url }, ctx.ip);
      return { ok: res.ok, message: res.note };
    }
    if (body.action === "scan") {
      const ent = orgEntitlements(orgId);
      if (!ent.secretScan) throw new ApiError(403, "Secret exposure detection is not included in the current plan.", "plan_limit");
      if (repo.status !== "verified") throw new ApiError(400, "Repository ownership must be verified before scanning.");
      const used = get<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE org_id = ? AND created_at >= ? AND status NOT IN ('draft','awaiting_authorization')", orgId, monthStartIso())?.c ?? 0;
      if (used >= ent.maxScansPerMonth) throw new ApiError(403, "Monthly scan quota reached.", "plan_limit");
      const r = run("INSERT INTO scan_jobs (org_id, target, target_type, modules_json, status, requested_by, is_demo, created_at, trigger_source) VALUES (?, ?, 'repo', ?, 'queued', ?, 0, ?, 'manual')", orgId, repo.url, JSON.stringify(["secrets"]), ctx.user!.id, nowIso());
      audit(orgId, ctx.user!.id, "scan.created", "scan_job", r.lastInsertRowid, { target: repo.url, targetType: "repo" }, ctx.ip);
      kickWorker();
      return { ok: true, jobId: r.lastInsertRowid };
    }
    throw new ApiError(400, "Unknown action.");
  });
}

export async function DELETE(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const id = Number(p.id);
    if (!get("SELECT id FROM repositories WHERE id = ? AND org_id = ?", id, orgId)) throw new ApiError(404, "Repository not found.");
    run("DELETE FROM repositories WHERE id = ?", id);
    audit(orgId, ctx.user!.id, "repo.removed", "repository", id, {}, ctx.ip);
    return { ok: true };
  });
}
