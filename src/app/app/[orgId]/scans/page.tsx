import { Radar } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import ScansView, { type JobRow } from "@/components/org/ScansView";
import { all, get, parseJson } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";
import { monthStartIso, orgEntitlements } from "@/lib/plans";

export const dynamic = "force-dynamic";

export default async function ScansPage({ params, searchParams }: { params: Promise<{ orgId: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const orgId = Number((await params).orgId);
  const sp = await searchParams;
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "scans.read");
  const { t } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND sj.is_demo = 0";
  const rawJobs = all<Record<string, unknown>>(
    `SELECT sj.*, a.hostname AS asset_hostname, sp.name AS profile_name, u.name AS requested_by_name
     FROM scan_jobs sj LEFT JOIN assets a ON a.id = sj.asset_id LEFT JOIN scan_profiles sp ON sp.id = sj.profile_id LEFT JOIN users u ON u.id = sj.requested_by
     WHERE sj.org_id = ?${demo} ORDER BY sj.created_at DESC LIMIT 100`, orgId
  );
  const jobs: JobRow[] = rawJobs.map((j) => ({
    id: j.id as number, target: j.target as string, target_type: j.target_type as string, status: j.status as string, progress: j.progress as number,
    phase: (j.phase as string) || null, error: (j.error as string) || null, created_at: j.created_at as string, started_at: (j.started_at as string) || null,
    finished_at: (j.finished_at as string) || null, scheduled_for: (j.scheduled_for as string) || null, trigger_source: (j.trigger_source as string) || "manual",
    asset_hostname: (j.asset_hostname as string) || null, profile_name: (j.profile_name as string) || null, requested_by_name: (j.requested_by_name as string) || null,
    modules: parseJson<string[]>(j.modules_json as string, []), summary: parseJson(j.summary_json as string, {}),
  }));
  const profiles = all<{ id: number; name: string; description: string | null; modules_json: string; port_profile: string | null }>(
    "SELECT id, name, description, modules_json, port_profile FROM scan_profiles WHERE org_id IS NULL OR org_id = ? ORDER BY is_system DESC, id ASC", orgId
  ).map((p) => ({ id: p.id, name: p.name, description: p.description, modules: parseJson<string[]>(p.modules_json, []), port_profile: p.port_profile }));
  const assets = all<{ id: number; hostname: string }>(
    `SELECT id, hostname FROM assets WHERE org_id = ? AND asset_type IN ('domain','subdomain') AND ownership_status = 'verified' AND scope_status = 'in_scope' AND removed_at IS NULL${access.org.is_demo ? "" : " AND is_demo = 0"} ORDER BY hostname`, orgId
  );
  const repos = all<{ id: number; url: string }>("SELECT id, url FROM repositories WHERE org_id = ? AND status = 'verified' ORDER BY url", orgId);
  const ent = orgEntitlements(orgId);
  const used = get<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE org_id = ? AND created_at >= ? AND status NOT IN ('draft','awaiting_authorization')", orgId, monthStartIso())?.c ?? 0;
  const preset = typeof sp.asset === "string" ? Number(sp.asset) : undefined;
  return (
    <div>
      <PageHeader title={t("scans.title")} sub={t("scans.subtitle")} icon={Radar} />
      <ScansView
        orgId={orgId}
        isDemo={!!access.org.is_demo}
        jobs={jobs}
        profiles={profiles}
        assets={assets}
        repos={repos}
        ent={{ scanModules: ent.scanModules, maxScansPerMonth: ent.maxScansPerMonth }}
        used={used}
        canCreate={access.can("scans.create")}
        canExecute={access.can("scans.execute")}
        presetAssetId={preset && assets.some((a) => a.id === preset) ? preset : undefined}
      />
    </div>
  );
}
