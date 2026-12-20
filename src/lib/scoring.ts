import { all, get, run, nowIso, parseJson, setting } from "./db";
import { clamp } from "./util";

export const SEVERITY_DEDUCTION: Record<string, number> = { critical: 40, high: 25, medium: 12, low: 5, info: 0 };

export type ScoreCategoryDef = { key: string; label: string; categories: string[]; module: string | null; defaultWeight: number };

export const SCORE_CATEGORIES: ScoreCategoryDef[] = [
  { key: "tls", label: "TLS & certificates", categories: ["tls_weakness", "certificate_expiration"], module: "tls", defaultWeight: 15 },
  { key: "dns", label: "DNS configuration", categories: ["dns_misconfiguration"], module: "dns", defaultWeight: 15 },
  { key: "email", label: "Email authentication", categories: ["email_authentication"], module: "dns", defaultWeight: 15 },
  { key: "http", label: "HTTP security", categories: ["http_security"], module: "http", defaultWeight: 10 },
  { key: "network", label: "Network exposure", categories: ["network_exposure"], module: "network", defaultWeight: 15 },
  { key: "secrets", label: "Secret exposure", categories: ["secret_exposure"], module: "secrets", defaultWeight: 10 },
  { key: "disclosure", label: "Vulnerability disclosure", categories: ["vulnerability_disclosure"], module: "disclosure", defaultWeight: 5 },
  { key: "remediation", label: "Remediation performance", categories: [], module: null, defaultWeight: 10 },
  { key: "exposure", label: "Asset exposure", categories: ["attack_surface", "configuration_drift", "ownership_uncertainty"], module: "discovery", defaultWeight: 5 },
];

export type CategoryScore = {
  key: string;
  label: string;
  score: number;
  weight: number;
  covered: boolean;
  counts: Record<string, number>;
};

export type PostureResult = {
  score: number | null;
  grade: string;
  label: string;
  breakdown: CategoryScore[];
  coverage: { covered: number; total: number; percent: number; modules: Record<string, boolean> };
  confidence: "low" | "medium" | "high";
  freshness: string | null;
  openBySeverity: Record<string, number>;
  openOverdueTasks: number;
  weights: Record<string, number>;
  computedAt: string;
  note: string;
};

export function getScoreWeights(orgSettings: Record<string, unknown>): Record<string, number> {
  const defaults = parseJson<Record<string, number>>(setting("default_score_weights", "{}"), {});
  const orgWeights = (orgSettings.score_weights as Record<string, number> | undefined) || {};
  const out: Record<string, number> = {};
  for (const c of SCORE_CATEGORIES) {
    const w = Number(orgWeights[c.key] ?? defaults[c.key] ?? c.defaultWeight);
    out[c.key] = Number.isFinite(w) && w >= 0 ? w : c.defaultWeight;
  }
  return out;
}

const OPEN_STATUSES = ["new", "open", "acknowledged", "in_progress", "reopened"];

export function computePosture(orgId: number): PostureResult {
  const org = get<{ settings_json: string; is_demo: number }>("SELECT settings_json, is_demo FROM organizations WHERE id = ?", orgId);
  const settings = parseJson<Record<string, unknown>>(org?.settings_json, {});
  const weights = getScoreWeights(settings);
  const demoClause = org?.is_demo ? "" : " AND is_demo = 0";
  const since = new Date(Date.now() - 45 * 86400000).toISOString();
  const findings = all<{ category: string; severity: string; status: string; due_date: string | null }>(
    `SELECT category, severity, status, due_date FROM findings WHERE org_id = ?${demoClause}`, orgId
  );
  // Module coverage: a module is covered when a scan produced at least one completed observation in the last 45 days.
  const moduleRows = all<{ module: string }>(
    `SELECT DISTINCT sr.module FROM scan_results sr JOIN scan_jobs sj ON sj.id = sr.scan_job_id
     WHERE sr.org_id = ? AND sj.status IN ('completed','partially_completed') AND sr.created_at >= ?
       AND sr.status IN ('ok','finding','info') AND sj.is_demo = ?`,
    orgId, since, org?.is_demo ? 1 : 0
  );
  const coveredModules = new Set(moduleRows.map((r) => r.module));
  const modulesMap: Record<string, boolean> = {};
  for (const m of ["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"]) modulesMap[m] = coveredModules.has(m);
  const assetCount = get<{ c: number }>("SELECT COUNT(*) AS c FROM assets WHERE org_id = ? AND ownership_status IN ('verified','pending') AND removed_at IS NULL", orgId)?.c ?? 0;
  const assessmentCount = get<{ c: number }>("SELECT COUNT(*) AS c FROM scan_jobs WHERE org_id = ? AND status IN ('completed','partially_completed')", orgId)?.c ?? 0;

  const openFindings = findings.filter((f) => OPEN_STATUSES.includes(f.status));
  const openBySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of openFindings) openBySeverity[f.severity] = (openBySeverity[f.severity] || 0) + 1;

  const breakdown: CategoryScore[] = [];
  let weightedSum = 0;
  let weightTotal = 0;
  for (const c of SCORE_CATEGORIES) {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of openFindings) if (c.categories.includes(f.category)) counts[f.severity]++;
    let covered: boolean;
    let score: number;
    if (c.key === "remediation") {
      covered = assessmentCount > 0;
      const tasks = all<{ status: string; due_date: string | null }>("SELECT status, due_date FROM remediation_tasks WHERE org_id = ? AND status NOT IN ('done','cancelled')", orgId);
      const now = new Date().toISOString().slice(0, 10);
      const overdue = tasks.filter((t) => t.due_date && t.due_date < now).length;
      score = tasks.length ? clamp(100 - (overdue / tasks.length) * 60 - (tasks.length > 0 ? 0 : 0), 0, 100) : 100;
      counts.overdue = overdue;
      counts.openTasks = tasks.length;
    } else {
      covered = c.key === "exposure" ? assetCount > 0 && (coveredModules.has("discovery") || assessmentCount > 0) : !!c.module && coveredModules.has(c.module);
      let deduction = 0;
      for (const [sev, n] of Object.entries(counts)) deduction += (SEVERITY_DEDUCTION[sev] || 0) * n;
      score = clamp(100 - deduction, 0, 100);
    }
    if (covered) {
      weightedSum += score * weights[c.key];
      weightTotal += weights[c.key];
    }
    breakdown.push({ key: c.key, label: c.label, score: Math.round(score), weight: weights[c.key], covered, counts });
  }

  const coveredCount = breakdown.filter((b) => b.covered).length;
  const coveragePercent = Math.round((coveredCount / SCORE_CATEGORIES.length) * 100);
  const score = weightTotal > 0 ? Math.round((weightedSum / weightTotal) * 10) / 10 : null;
  const grade = score === null ? "N/A" : score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : score >= 50 ? "E" : "F";
  const label = score === null ? "not_assessed" : score >= 90 ? "excellent" : score >= 80 ? "good" : score >= 70 ? "fair" : score >= 50 ? "weak" : "poor";
  const confidence: "low" | "medium" | "high" = coveragePercent >= 75 ? "high" : coveragePercent >= 40 ? "medium" : "low";
  const fresh = get<{ t: string | null }>("SELECT MAX(finished_at) AS t FROM scan_jobs WHERE org_id = ? AND status IN ('completed','partially_completed')", orgId);
  const today = new Date().toISOString().slice(0, 10);
  const openOverdueTasks = all<{ id: number }>("SELECT id FROM remediation_tasks WHERE org_id = ? AND status NOT IN ('done','cancelled') AND due_date IS NOT NULL AND due_date < ?", orgId, today).length;

  return {
    score, grade, label, breakdown, coverage: { covered: coveredCount, total: SCORE_CATEGORIES.length, percent: coveragePercent, modules: modulesMap },
    confidence, freshness: fresh?.t || null, openBySeverity, openOverdueTasks, weights,
    computedAt: nowIso(),
    note: "The External Security Posture Score is a weighted indicator based on observed exposures within assessed coverage. It is not a certification or a guarantee of security. Critical findings remain listed regardless of the score.",
  };
}

export function recordScoreSnapshot(orgId: number, jobId: number | null = null) {
  const p = computePosture(orgId);
  const org = get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", orgId);
  run(
    "INSERT INTO score_history (org_id, score, grade, breakdown_json, coverage_json, captured_at, job_id, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    orgId, p.score ?? 0, p.grade, JSON.stringify({ breakdown: p.breakdown, openBySeverity: p.openBySeverity, confidence: p.confidence }), JSON.stringify(p.coverage), nowIso(), jobId, org?.is_demo ? 1 : 0
  );
  return p;
}
