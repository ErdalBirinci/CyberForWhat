import { all, get, run, nowIso, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements, monthStartIso } from "@/lib/plans";
import { canActivelyScanHost } from "@/lib/scope";
import { ALL_MODULES, kickWorker } from "@/lib/worker";
import { normalizeDomain } from "@/lib/util";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "scans.read");
    const jobs = all<Record<string, unknown>>(
      `SELECT sj.*, a.hostname AS asset_hostname, sp.name AS profile_name, u.name AS requested_by_name
       FROM scan_jobs sj LEFT JOIN assets a ON a.id = sj.asset_id LEFT JOIN scan_profiles sp ON sp.id = sj.profile_id LEFT JOIN users u ON u.id = sj.requested_by
       WHERE sj.org_id = ? ORDER BY sj.created_at DESC LIMIT 100`, orgId
    );
    return { jobs: jobs.map((j) => ({ ...j, logs_json: undefined, summary: parseJson(j.summary_json as string, {}), modules: parseJson(j.modules_json as string, []) })) };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "scans.create");
    const body = (await req.json().catch(() => ({}))) as { assetId?: number; target?: string; targetType?: string; profileId?: number; modules?: string[]; portProfile?: string; scheduledFor?: string };
    const org = get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", orgId)!;
    if (org.is_demo) throw new ApiError(400, "The demo organization holds fictional data and cannot be scanned. Register and verify your own domain to run real assessments.");
    const ent = orgEntitlements(orgId);
    const now = nowIso();

    // Monthly quota
    const used = get<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE org_id = ? AND created_at >= ? AND status NOT IN ('draft','awaiting_authorization')", orgId, monthStartIso())?.c ?? 0;
    if (used >= ent.maxScansPerMonth) throw new ApiError(403, `Monthly scan quota reached (${ent.maxScansPerMonth} scans on the current plan).`, "plan_limit");

    let target = "";
    let targetType: "domain" | "repo" = "domain";
    let assetId: number | null = null;

    if (body.assetId) {
      const asset = get<{ id: number; asset_type: string; hostname: string | null; ownership_status: string; scope_status: string }>("SELECT id, asset_type, hostname, ownership_status, scope_status FROM assets WHERE id = ? AND org_id = ?", body.assetId, orgId);
      if (!asset) throw new ApiError(404, "Asset not found.");
      if (!asset.hostname) throw new ApiError(400, "Asset has no hostname to scan.");
      target = normalizeDomain(asset.hostname);
      assetId = asset.id;
    } else if (body.targetType === "repo") {
      targetType = "repo";
      target = (body.target || "").trim();
      const repo = get<{ id: number; status: string }>("SELECT id, status FROM repositories WHERE org_id = ? AND url = ?", orgId, target);
      if (!repo) throw new ApiError(404, "Repository is not registered for this organization.");
      if (repo.status !== "verified") throw new ApiError(400, "Repository ownership is not verified.");
    } else {
      target = normalizeDomain(body.target || "");
      if (!target) throw new ApiError(400, "A verified asset or target is required.");
      const asset = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND hostname = ? AND asset_type IN ('domain','subdomain')", orgId, target);
      if (!asset) throw new ApiError(400, "Target is not in the asset inventory. Register and verify it first.");
      assetId = asset.id;
    }

    if (targetType === "domain") {
      const scope = canActivelyScanHost(orgId, target);
      if (!scope.ok) throw new ApiError(403, `Scope validation failed: ${scope.reason}`, "scope");
    }

    // Profile / modules
    let modules: string[] = [];
    let portProfile: string | null = body.portProfile || null;
    let profileId: number | null = body.profileId || null;
    if (profileId) {
      const prof = get<{ id: number; modules_json: string; port_profile: string | null }>("SELECT id, modules_json, port_profile FROM scan_profiles WHERE id = ? AND (org_id IS NULL OR org_id = ?)", profileId, orgId);
      if (!prof) throw new ApiError(404, "Scan profile not found.");
      modules = parseJson<string[]>(prof.modules_json, []);
      if (!portProfile) portProfile = prof.port_profile;
    } else if (Array.isArray(body.modules) && body.modules.length) {
      modules = body.modules.filter((m) => (ALL_MODULES as readonly string[]).includes(m));
    }
    if (!modules.length) modules = ["dns", "tls", "http", "disclosure"];
    if (targetType === "repo") modules = ["secrets"];
    if (targetType === "domain" && modules.includes("secrets") && !ent.secretScan) modules = modules.filter((m) => m !== "secrets");
    if (targetType === "domain" && modules.includes("network") && !ent.networkScan) modules = modules.filter((m) => m !== "network");
    if (targetType === "domain" && modules.includes("discovery") && !ent.scanModules.includes("discovery")) modules = modules.filter((m) => m !== "discovery");
    const requestedPlanRestricted = (body.modules || []).filter((m) => !ent.scanModules.includes(m));
    if (requestedPlanRestricted.length && !body.profileId) throw new ApiError(403, `Module(s) not included in the current plan: ${requestedPlanRestricted.join(", ")}.`, "plan_limit");
    if (!modules.length) throw new ApiError(403, "None of the requested modules are included in the current plan.", "plan_limit");
    if (portProfile && !["web", "remote_admin", "mail", "database", "file", "infrastructure", "full_safe"].includes(portProfile)) throw new ApiError(400, "Invalid port profile.");

    let status = "queued";
    let scheduledFor: string | null = null;
    if (body.scheduledFor) {
      const t = Date.parse(body.scheduledFor);
      if (Number.isNaN(t) || t < Date.now() - 60000) throw new ApiError(400, "Scheduled time must be in the future.");
      status = "scheduled";
      scheduledFor = new Date(t).toISOString();
    }

    const r = run(
      "INSERT INTO scan_jobs (org_id, asset_id, target, target_type, profile_id, modules_json, port_profile, status, requested_by, scheduled_for, is_demo, created_at, trigger_source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'manual')",
      orgId, assetId, target, targetType, profileId, JSON.stringify(modules), portProfile, status, ctx.user!.id, scheduledFor, now
    );
    audit(orgId, ctx.user!.id, "scan.created", "scan_job", r.lastInsertRowid, { target, targetType, modules, status }, ctx.ip);
    if (status === "queued") kickWorker();
    return { ok: true, jobId: r.lastInsertRowid, status };
  });
}
