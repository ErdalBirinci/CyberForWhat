import fs from "node:fs";
import { all, dbPath, get, setting, parseJson } from "@/lib/db";
import { requirePlatformAdmin, withApi } from "@/lib/api";
import { allPlans } from "@/lib/plans";

export async function GET(req: Request) {
  return withApi(async () => {
    await requirePlatformAdmin(req);
    const orgs = all<{ id: number; name: string; is_demo: number; suspended_at: string | null; created_at: string; plan_id: string | null; members: number; assets: number; open_findings: number }>(
      `SELECT o.id, o.name, o.is_demo, o.suspended_at, o.created_at, s.plan_id,
        (SELECT COUNT(*) FROM organization_memberships m WHERE m.org_id = o.id) AS members,
        (SELECT COUNT(*) FROM assets a WHERE a.org_id = o.id AND a.removed_at IS NULL) AS assets,
        (SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id AND f.status NOT IN ('resolved','false_positive','accepted_risk')) AS open_findings
       FROM organizations o LEFT JOIN subscriptions s ON s.org_id = o.id ORDER BY o.id ASC`
    );
    const users = all<{ id: number; email: string; name: string; is_platform_admin: number; mfa_enabled: number; locked_until: string | null; email_verified_at: string | null; created_at: string; last_login_at: string | null }>(
      "SELECT id, email, name, is_platform_admin, mfa_enabled, locked_until, email_verified_at, created_at, last_login_at FROM users ORDER BY id DESC LIMIT 200"
    );
    const jobs = all("SELECT id, org_id, target, target_type, status, progress, phase, created_at, finished_at, error, is_demo FROM scan_jobs ORDER BY id DESC LIMIT 60");
    const stateCounts = all<{ status: string; c: number }>("SELECT status, COUNT(*) AS c FROM scan_jobs GROUP BY status");
    let dbSize = 0;
    try { dbSize = fs.statSync(dbPath()).size; } catch { dbSize = 0; }
    const outbox = all("SELECT id, to_email, subject, status, created_at FROM outbox_emails ORDER BY id DESC LIMIT 30");
    const audit = all("SELECT a.id, a.org_id, a.action, a.entity_type, a.entity_id, a.created_at, u.email AS actor_email FROM audit_events a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 60");
    return {
      orgs, users, jobs, jobCounts: stateCounts, plans: allPlans(), outbox,
      audit,
      settings: {
        kill_switch: setting("scan_kill_switch", "0") === "1",
        max_concurrent_jobs: Number(setting("max_concurrent_jobs", "2")) || 2,
        asset_removal_threshold: Number(setting("asset_removal_threshold", "3")) || 3,
        default_score_weights: parseJson(setting("default_score_weights", "{}"), {}),
        payment_provider: setting("payment_provider", "not_configured"),
      },
      health: {
        db: "ok", dbSize,
        schedulerStarted: !!globalThis.__cfwSchedulerStarted,
        emailProvider: process.env.CFW_EMAIL_PROVIDER ? "configured" : "unconfigured",
        aiProvider: process.env.OPENAI_API_KEY ? "configured" : "local_only",
        running: all<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE status = 'running'")?.[0]?.c ?? 0,
        queued: all<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE status = 'queued'")?.[0]?.c ?? 0,
      },
    };
  });
}
