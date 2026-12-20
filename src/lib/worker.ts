// Scan orchestration, finding lifecycle, change detection and scheduled monitoring.
import crypto from "node:crypto";
import { all, get, run, nowIso, parseJson, setting } from "./db";
import type { CheckResult, FindingDraft } from "./scan-types";
import { errored, skipped, unavailable } from "./scan-types";
import { computeFindingRisk, labelSeverity } from "./risk";
import { computePosture, recordScoreSnapshot } from "./scoring";
import { audit } from "./audit";
import { notifyOrg } from "./notify";
import { canActivelyScanHost, resolvePublicIps, ipAuthorized, authorizedCidrs, verifiedDomainForHost } from "./scope";
import { normalizeDomain, ipInCidr, severityRank } from "./util";
import { orgEntitlements } from "./plans";
import { runDiscovery } from "./scanners/discovery";
import { runDnsChecks } from "./scanners/dns";
import { inspectTls, tlsFailureCheck } from "./scanners/tls";
import { runHttpChecks } from "./scanners/http";
import { runSecurityTxtChecks } from "./scanners/securitytxt";
import { scanPorts, networkChecks } from "./scanners/network";
import { scanRepository, parseRepoUrl } from "./scanners/secrets";

declare global {
  // eslint-disable-next-line no-var
  var __cfwRunningJobs: Set<number> | undefined;
  // eslint-disable-next-line no-var
  var __cfwSchedulerStarted: boolean | undefined;
  // eslint-disable-next-line no-var
  var __cfwWorkerKick: boolean | undefined;
}

function runningSet(): Set<number> {
  if (!globalThis.__cfwRunningJobs) globalThis.__cfwRunningJobs = new Set<number>();
  return globalThis.__cfwRunningJobs;
}

export const ALL_MODULES = ["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"] as const;

const CATEGORY_MODULE: Record<string, string> = {
  tls_weakness: "tls", certificate_expiration: "tls", dns_misconfiguration: "dns", email_authentication: "dns",
  http_security: "http", network_exposure: "network", secret_exposure: "secrets", vulnerability_disclosure: "disclosure",
  attack_surface: "discovery", configuration_drift: "dns", ownership_uncertainty: "discovery",
};

type JobRow = {
  id: number; org_id: number; asset_id: number | null; target: string; target_type: string; profile_id: number | null;
  modules_json: string; port_profile: string | null; status: string; attempts: number; max_attempts: number; cancel_requested: number;
  is_demo: number; trigger_source: string; logs_json: string;
};
type AssetRow = {
  id: number; org_id: number; asset_type: string; hostname: string | null; ip: string | null; port: number | null; service: string | null;
  ownership_status: string; scope_status: string; business_criticality: string; state_json: string | null; miss_count: number; is_demo: number;
};

function appendLog(jobId: number, level: "info" | "warn" | "error", message: string) {
  const row = get<{ logs_json: string }>("SELECT logs_json FROM scan_jobs WHERE id = ?", jobId);
  const logs = parseJson<{ ts: string; level: string; message: string }[]>(row?.logs_json, []);
  logs.push({ ts: nowIso(), level, message });
  run("UPDATE scan_jobs SET logs_json = ? WHERE id = ?", JSON.stringify(logs.slice(-250)), jobId);
}

function setJob(jobId: number, phase: string, progress: number) {
  run("UPDATE scan_jobs SET phase = ?, progress = ? WHERE id = ?", phase, progress, jobId);
}

function isCancelled(jobId: number): boolean {
  const r = get<{ cancel_requested: number }>("SELECT cancel_requested FROM scan_jobs WHERE id = ?", jobId);
  return !!r?.cancel_requested;
}

function failJob(job: JobRow, message: string, status: "failed" | "cancelled" = "failed") {
  run("UPDATE scan_jobs SET status = ?, error = ?, finished_at = ?, phase = 'finished' WHERE id = ?", status, message, nowIso(), job.id);
  appendLog(job.id, status === "cancelled" ? "warn" : "error", message);
  audit(job.org_id, null, `scan.${status}`, "scan_job", job.id, { reason: message });
  notifyOrg(job.org_id, "scan.failed", `Scan ${status === "cancelled" ? "cancelled" : "failed"}: ${job.target}`, message, { entityType: "scan_job", entityId: job.id, severity: "medium", isDemo: !!job.is_demo });
}

// ---------------- Worker loop ----------------

export function kickWorker() {
  if (globalThis.__cfwWorkerKick) return;
  globalThis.__cfwWorkerKick = true;
  setTimeout(() => {
    globalThis.__cfwWorkerKick = false;
    try {
      tick();
    } catch (e) {
      console.error("[worker] tick error", e);
    }
  }, 30);
}

export function tick() {
  if (setting("scan_kill_switch", "0") === "1") return;
  const maxConcurrent = Math.max(1, Number(setting("max_concurrent_jobs", "2")) || 2);
  const running = runningSet();
  if (running.size >= maxConcurrent) return;
  const queued = all<JobRow>("SELECT * FROM scan_jobs WHERE status = 'queued' AND cancel_requested = 0 ORDER BY created_at ASC LIMIT ?", maxConcurrent + 2);
  for (const job of queued) {
    if (running.size >= maxConcurrent) break;
    if (running.has(job.id)) continue;
    running.add(job.id);
    executeJob(job.id)
      .catch((e) => {
        console.error("[worker] job crash", job.id, e);
        const j = get<JobRow>("SELECT * FROM scan_jobs WHERE id = ?", job.id);
        if (j && !["completed", "failed", "cancelled", "partially_completed"].includes(j.status)) failJob(j, `Unexpected worker error: ${String((e as Error)?.message || e).slice(0, 200)}`);
      })
      .finally(() => {
        running.delete(job.id);
        if (running.size < maxConcurrent) kickWorker();
      });
  }
}

// ---------------- Asset helpers ----------------

function ensureIpAsset(orgId: number, ip: string, source: string, parentHostId: number | null, isDemo = 0): number {
  const existing = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'ip' AND ip = ?", orgId, ip);
  const now = nowIso();
  const authorized = !isDemo && authorizedCidrs(orgId).some((c) => ipInCidr(ip, c.cidr));
  if (existing) {
    if (authorized) run("UPDATE assets SET ownership_status = 'verified', last_seen = ?, updated_at = ? WHERE id = ? AND ownership_status = 'pending'", now, now, existing.id);
    else run("UPDATE assets SET last_seen = ?, updated_at = ? WHERE id = ?", now, now, existing.id);
    if (parentHostId) addRelationship(orgId, parentHostId, existing.id, "resolves_to");
    return existing.id;
  }
  const r = run(
    "INSERT INTO assets (org_id, asset_type, ip, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, is_demo, created_at, updated_at) VALUES (?, 'ip', ?, ?, 'in_scope', ?, ?, ?, 'medium', 'internet', ?, ?, ?)",
    orgId, ip, authorized ? "verified" : "pending", source, now, now, isDemo, now, now
  );
  if (parentHostId) addRelationship(orgId, parentHostId, r.lastInsertRowid, "resolves_to");
  return r.lastInsertRowid;
}

function ensureServiceAsset(orgId: number, ip: string, port: number, protocol: string, service: string, ipAssetId: number | null, isDemo = 0): number {
  const existing = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'service' AND ip = ? AND port = ? AND protocol = ?", orgId, ip, port, protocol);
  const now = nowIso();
  if (existing) {
    run("UPDATE assets SET service = ?, last_seen = ?, removed_at = NULL, updated_at = ? WHERE id = ?", service, now, now, existing.id);
    if (ipAssetId) addRelationship(orgId, existing.id, ipAssetId, "hosted_on");
    return existing.id;
  }
  const r = run(
    "INSERT INTO assets (org_id, asset_type, ip, port, protocol, service, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, is_demo, created_at, updated_at) VALUES (?, 'service', ?, ?, ?, ?, 'verified', 'in_scope', 'network_scan', ?, ?, 'medium', 'internet', ?, ?, ?)",
    orgId, ip, port, protocol, service, now, now, isDemo, now, now
  );
  if (ipAssetId) addRelationship(orgId, r.lastInsertRowid, ipAssetId, "hosted_on");
  return r.lastInsertRowid;
}

function addRelationship(orgId: number, sourceId: number, targetId: number, relation: string, inferred = 1) {
  if (sourceId === targetId) return;
  run("INSERT OR IGNORE INTO asset_relationships (org_id, source_asset_id, target_asset_id, relation_type, inferred, created_at) VALUES (?, ?, ?, ?, ?, ?)", orgId, sourceId, targetId, relation, inferred, nowIso());
}

function resolveAssetId(orgId: number, label: string | undefined, fallbackAssetId: number | null): number | null {
  if (!label) return fallbackAssetId;
  if (label.includes("#")) return null; // repository file reference: not an inventory asset
  const ipport = label.match(/^([0-9a-fA-F:.]+):(\d+)$/);
  if (ipport) {
    const row = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'service' AND ip = ? AND port = ?", orgId, ipport[1], Number(ipport[2]));
    if (row) return row.id;
  }
  const host = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND hostname = ? AND asset_type IN ('domain','subdomain')", orgId, normalizeDomain(label));
  if (host) return host.id;
  const ip = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'ip' AND ip = ?", orgId, label);
  if (ip) return ip.id;
  return fallbackAssetId;
}

// ---------------- Findings sync ----------------

function syncFindings(job: JobRow, checks: CheckResult[], mainAssetId: number | null, succeededModules: Set<string>) {
  const orgId = job.org_id;
  const now = nowIso();
  const assetCache = new Map<string, AssetRow | undefined>();
  const getAssetCached = (id: number | null) => {
    if (id === null) return undefined;
    if (!assetCache.has(String(id))) assetCache.set(String(id), get<AssetRow>("SELECT * FROM assets WHERE id = ? AND org_id = ?", id, orgId));
    return assetCache.get(String(id));
  };
  const touched = new Set<string>();

  for (const c of checks) {
    if (!c.findings || !c.findings.length) continue;
    for (const draft of c.findings) {
      const assetId = resolveAssetId(orgId, draft.assetLabel, mainAssetId);
      const asset = getAssetCached(assetId);
      const label = draft.assetLabel || asset?.hostname || asset?.ip || job.target;
      const fingerprint = sha(`${draft.code}|${assetId ?? label}`);
      touched.add(fingerprint);
      const risk = computeFindingRisk({
        severity: draft.severity, confidence: draft.confidence,
        businessCriticality: asset?.business_criticality || "medium", exposure: "internet", exploitability: draft.exploitability || "unknown",
      });
      const existing = get<{ id: number; status: string; severity: string; risk_score: number }>("SELECT id, status, severity, risk_score FROM findings WHERE org_id = ? AND fingerprint = ?", orgId, fingerprint);
      if (existing) {
        let status = existing.status;
        let resolvedAt: string | null = null;
        let reopened = false;
        if (status === "resolved" || status === "false_positive") {
          status = "reopened";
          reopened = true;
        } else if (status === "accepted_risk") {
          const acc = get<{ expires_at: string | null }>("SELECT expires_at FROM risk_acceptances WHERE finding_id = ? AND revoked_at IS NULL ORDER BY id DESC LIMIT 1", existing.id);
          if (!acc || (acc.expires_at && Date.parse(acc.expires_at) < Date.now())) { status = "reopened"; reopened = true; }
        }
        run(
          `UPDATE findings SET title = ?, description = ?, severity = ?, confidence = ?, business_impact = ?, technical_impact = ?, exploitability = ?, evidence = ?, remediation = ?, remediation_steps_json = ?, references_json = ?, risk_score = ?, risk_reason = ?, status = ?, scan_job_id = ?, last_observed = ?, resolved_at = ?, asset_id = ?, updated_at = ? WHERE id = ?`,
          draft.title, draft.description, draft.severity, draft.confidence, draft.businessImpact || null, draft.technicalImpact || null, draft.exploitability || null,
          draft.evidence || null, draft.remediation || null, JSON.stringify(draft.remediationSteps || []), JSON.stringify(draft.references || []), risk.score, risk.reason,
          status, job.id, now, resolvedAt, assetId, now, existing.id
        );
        if (reopened) {
          addFindingHistory(existing.id, orgId, null, "reopened", `Detected again by scan job #${job.id}`);
          run("INSERT INTO finding_evidence (finding_id, org_id, kind, label, data_json, created_at) VALUES (?, ?, 'evidence', ?, ?, ?)", existing.id, orgId, `Re-observed ${now.slice(0, 10)}`, JSON.stringify({ evidence: draft.evidence || "", scan_job_id: job.id, findings: draft.details || {} }), now);
          if (severityRank(draft.severity) >= severityRank("high")) notifyOrg(orgId, draft.severity === "critical" ? "finding.critical" : "finding.high", `${labelSeverity(draft.severity)} finding detected again: ${draft.title}`, `${label}: ${draft.description.slice(0, 200)}`, { entityType: "finding", entityId: existing.id, severity: draft.severity, isDemo: !!job.is_demo });
        }
        void existing;
      } else {
        const r = run(
          `INSERT INTO findings (org_id, asset_id, asset_label, scan_job_id, category, code, title, description, severity, confidence, business_impact, technical_impact, exploitability, evidence, remediation, remediation_steps_json, references_json, risk_score, risk_reason, status, fingerprint, first_detected, last_observed, is_demo, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?)`,
          orgId, assetId, label, job.id, draft.category, draft.code, draft.title, draft.description, draft.severity, draft.confidence,
          draft.businessImpact || null, draft.technicalImpact || null, draft.exploitability || null, draft.evidence || null, draft.remediation || null,
          JSON.stringify(draft.remediationSteps || []), JSON.stringify(draft.references || []), risk.score, risk.reason, fingerprint, now, now, job.is_demo, now, now
        );
        const findingId = r.lastInsertRowid;
        run("INSERT INTO finding_evidence (finding_id, org_id, kind, label, data_json, created_at) VALUES (?, ?, 'evidence', ?, ?, ?)", findingId, orgId, `Observed by scan job #${job.id}`, JSON.stringify({ evidence: draft.evidence || "", findings: draft.details || {}, scan_job_id: job.id }), now);
        addFindingHistory(findingId, orgId, null, "created", `Detected by scan job #${job.id} (${c.module}/${c.check})`);
        if (draft.severity === "critical") notifyOrg(orgId, "finding.critical", `Critical finding: ${draft.title}`, `${label}: ${draft.description.slice(0, 220)}`, { entityType: "finding", entityId: findingId, severity: "critical", isDemo: !!job.is_demo });
        else if (draft.severity === "high") notifyOrg(orgId, "finding.high", `High finding: ${draft.title}`, `${label}: ${draft.description.slice(0, 220)}`, { entityType: "finding", entityId: findingId, severity: "high", isDemo: !!job.is_demo });
      }
    }
  }

  // Resolve findings that were not observed again, restricted to assets and categories covered by successful modules in this run.
  const assetIds = new Set<number>();
  if (mainAssetId) assetIds.add(mainAssetId);
  for (const c of checks) {
    for (const f of c.findings || []) {
      const id = resolveAssetId(orgId, f.assetLabel, mainAssetId);
      if (id) assetIds.add(id);
    }
  }
  const open = all<{ id: number; fingerprint: string; category: string; title: string; asset_label: string | null; asset_id: number | null; severity: string }>(
    "SELECT id, fingerprint, category, title, asset_label, asset_id, severity FROM findings WHERE org_id = ? AND status IN ('new','open','acknowledged','in_progress','reopened') AND scan_job_id IS NOT NULL AND scan_job_id != ?",
    orgId, job.id
  );
  for (const f of open) {
    if (touched.has(f.fingerprint)) continue;
    const mod = CATEGORY_MODULE[f.category];
    if (!mod || !succeededModules.has(mod)) continue;
    const assetMatch = (f.asset_id && assetIds.has(f.asset_id)) || (!f.asset_id && f.asset_label === job.target);
    if (!assetMatch) continue;
    run("UPDATE findings SET status = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ?", now, now, f.id);
    addFindingHistory(f.id, orgId, null, "resolved", `Not observed again in scan job #${job.id}`);
    notifyOrg(orgId, "finding.resolved", `Finding resolved: ${f.title}`, `The finding on ${f.asset_label || job.target} was not observed again and is marked resolved. Verify the fix and close it.`, { entityType: "finding", entityId: f.id, severity: "info", isDemo: !!job.is_demo });
  }
}

export function addFindingHistory(findingId: number, orgId: number, userId: number | null, action: string, detail: string) {
  run("INSERT INTO finding_history (finding_id, org_id, user_id, action, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)", findingId, orgId, userId, action, detail, nowIso());
}

function sha(s: string): string {
  return crypto.createHash("sha256").update(s).digest("hex").slice(0, 32);
}

// ---------------- State extraction & change detection ----------------

export type AssetState = {
  ips?: string[];
  spf?: string[];
  dmarc?: string | null;
  dkimSelectors?: string[];
  caa?: string[];
  cert?: { fingerprint: string; validTo: string; issuer: string; tlsVersions: string[] } | null;
  headers?: Record<string, boolean>;
  cookies?: string[];
  securityTxt?: { found: boolean; expires: string | null; readinessScore: number } | null;
  openPorts?: number[];
  httpStatus?: number | null;
  server?: string | null;
};

export function extractState(checks: CheckResult[]): AssetState {
  const s: AssetState = {};
  for (const c of checks) {
    const d = (c.details || {}) as Record<string, unknown>;
    if (c.check.startsWith("resolve:") && Array.isArray(d.ips)) s.ips = d.ips as string[];
    if (c.check.startsWith("spf:") && d.analysis) s.spf = ((d.analysis as { records?: string[] }).records || []).slice();
    if (c.check.startsWith("dmarc:") && d.analysis) s.dmarc = ((d.analysis as { raw?: string }).raw || null);
    if (c.check.startsWith("dkim:") && d.analysis) s.dkimSelectors = ((d.analysis as { found?: { selector: string }[] }).found || []).map((f) => f.selector).sort();
    if (c.check.startsWith("caa:") && Array.isArray(d.records)) s.caa = (d.records as { raw: string }[]).map((r) => r.raw).sort();
    if (c.check.startsWith("tls:") && d.cert) {
      const cert = d.cert as { fingerprintSha256: string; validTo: string; issuer: string; tlsVersions: string[] };
      s.cert = { fingerprint: cert.fingerprintSha256, validTo: cert.validTo, issuer: cert.issuer, tlsVersions: cert.tlsVersions };
    }
    if (c.check.startsWith("http_headers:") && d.headerNames) {
      const names = (d.headerNames as string[]).map((n) => n.toLowerCase());
      const want = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy"];
      const h: Record<string, boolean> = {};
      for (const w of want) h[w] = names.includes(w);
      s.headers = h;
      if (Array.isArray(d.cookies)) s.cookies = (d.cookies as { name: string }[]).map((x) => x.name).sort();
    }
    if (c.check.startsWith("http_endpoint:") && typeof d.status === "number") s.httpStatus = d.status;
    if (c.check.startsWith("security_txt:") && d.analysis) {
      const a = d.analysis as { found: boolean; fields?: { expires: string | null } | null; readinessScore: number };
      s.securityTxt = { found: a.found, expires: a.fields?.expires ?? null, readinessScore: a.readinessScore };
    }
    if (c.check.startsWith("ports:") && Array.isArray(d.open)) s.openPorts = (d.open as { port: number }[]).map((o) => o.port).sort((a, b) => a - b);
  }
  return s;
}

function computeChanges(prev: AssetState | null, curr: AssetState): { type: string; summary: string; severity: string; prev?: unknown; curr?: unknown }[] {
  const events: { type: string; summary: string; severity: string; prev?: unknown; curr?: unknown }[] = [];
  if (!prev) return events;
  const diff = (a?: string[], b?: string[]) => {
    const A = new Set(a || []);
    const B = new Set(b || []);
    return { added: [...B].filter((x) => !A.has(x)), removed: [...A].filter((x) => !B.has(x)) };
  };
  if (prev.ips && curr.ips) {
    const d = diff(prev.ips, curr.ips);
    if (d.added.length || d.removed.length) events.push({ type: "dns_address_changed", severity: d.added.length ? "medium" : "low", summary: `IP addresses changed: ${d.added.length} added (${d.added.join(", ") || "-"}), ${d.removed.length} removed (${d.removed.join(", ") || "-"})`, prev: prev.ips, curr: curr.ips });
  }
  if (prev.cert && curr.cert && prev.cert.fingerprint !== curr.cert.fingerprint) {
    events.push({ type: "certificate_changed", severity: "low", summary: `TLS certificate was replaced. Previous expiry ${prev.cert.validTo.slice(0, 10)} (${prev.cert.issuer}), new expiry ${curr.cert.validTo.slice(0, 10)} (${curr.cert.issuer}).`, prev: prev.cert, curr: curr.cert });
  } else if (!prev.cert && curr.cert) {
    events.push({ type: "certificate_observed", severity: "info", summary: `Certificate observed: issuer ${curr.cert.issuer}, expires ${curr.cert.validTo.slice(0, 10)}.`, curr: curr.cert });
  }
  if (prev.cert && !curr.cert && curr.ips) {
    events.push({ type: "certificate_missing", severity: "medium", summary: "A previously observed TLS certificate was not observed in this scan. Repeated observations are required before treating the service as removed.", prev: prev.cert });
  }
  const dnsCompare: [string, string[] | null | undefined, string[] | null | undefined][] = [["SPF", prev.spf, curr.spf], ["DMARC", prev.dmarc ? [prev.dmarc] : prev.dmarc === null ? [] : undefined, curr.dmarc ? [curr.dmarc] : curr.dmarc === null ? [] : undefined], ["CAA", prev.caa, curr.caa], ["DKIM selectors", prev.dkimSelectors, curr.dkimSelectors]];
  for (const [name, a, b] of dnsCompare) {
    if (a === undefined || b === undefined) continue;
    const d = diff(a || [], b || []);
    if (d.added.length || d.removed.length) events.push({ type: "dns_changed", severity: "medium", summary: `${name} configuration changed: ${d.added.length} value(s) added, ${d.removed.length} removed.`, prev: a, curr: b });
  }
  if (prev.openPorts && curr.openPorts) {
    const d = diff(prev.openPorts.map(String), curr.openPorts.map(String));
    if (d.added.length) events.push({ type: "service_new", severity: "high", summary: `Newly open TCP port(s) detected: ${d.added.join(", ")}.`, prev: prev.openPorts, curr: curr.openPorts });
    if (d.removed.length) events.push({ type: "service_removed", severity: "info", summary: `Port(s) no longer open: ${d.removed.join(", ")}.`, prev: prev.openPorts, curr: curr.openPorts });
  }
  if (prev.headers && curr.headers) {
    const regressed = Object.keys(curr.headers).filter((k) => prev.headers![k] && !curr.headers![k]);
    const gained = Object.keys(curr.headers).filter((k) => !prev.headers![k] && curr.headers![k]);
    if (regressed.length) events.push({ type: "header_regression", severity: "high", summary: `Security header(s) disappeared: ${regressed.join(", ")}.`, prev: prev.headers, curr: curr.headers });
    if (gained.length) events.push({ type: "header_improved", severity: "info", summary: `Security header(s) added: ${gained.join(", ")}.`, prev: prev.headers, curr: curr.headers });
  }
  if (prev.securityTxt && curr.securityTxt) {
    if (prev.securityTxt.found !== curr.securityTxt.found || prev.securityTxt.expires !== curr.securityTxt.expires) {
      events.push({ type: "securitytxt_changed", severity: "low", summary: `security.txt changed: ${!prev.securityTxt.found && curr.securityTxt.found ? "file now present" : prev.securityTxt.found && !curr.securityTxt.found ? "file no longer found" : "Expires value changed"}.`, prev: prev.securityTxt, curr: curr.securityTxt });
    }
  }
  if (prev.httpStatus !== undefined && curr.httpStatus !== undefined && prev.httpStatus !== curr.httpStatus) {
    events.push({ type: "http_status_changed", severity: "info", summary: `HTTP status for the root URL changed from ${prev.httpStatus} to ${curr.httpStatus}.`, prev: prev.httpStatus, curr: curr.httpStatus });
  }
  return events;
}

// ---------------- Certificate persistence ----------------

function storeCertificate(orgId: number, assetId: number | null, cert: Record<string, unknown>, isDemo: number) {
  const hostname = String(cert.hostname || "");
  const port = Number(cert.port || 443);
  const fp = String(cert.fingerprintSha256 || "");
  if (!hostname || !fp) return;
  const now = nowIso();
  const existing = get<{ id: number }>("SELECT id FROM certificates WHERE org_id = ? AND hostname = ? AND port = ? AND fingerprint_sha256 = ?", orgId, hostname, port, fp);
  const latest = get<{ fingerprint_sha256: string; issuer: string | null; valid_to: string | null }>("SELECT fingerprint_sha256, issuer, valid_to FROM certificates WHERE org_id = ? AND hostname = ? AND port = ? ORDER BY last_seen DESC LIMIT 1", orgId, hostname, port);
  const san = Array.isArray(cert.san) ? cert.san : [];
  const tlsVersions = Array.isArray(cert.tlsVersions) ? cert.tlsVersions : [];
  const weak = tlsVersions.filter((v) => v === "TLSv1" || v === "TLSv1.1");
  if (existing) {
    run("UPDATE certificates SET last_seen = ?, subject = ?, issuer = ?, san_json = ?, valid_from = ?, valid_to = ?, key_type = ?, key_size = ?, tls_versions_json = ?, weak_protocols_json = ?, cipher = ?, self_signed = ?, chain_valid = ?, chain_errors = ?, asset_id = COALESCE(?, asset_id) WHERE id = ?",
      now, String(cert.subject || ""), String(cert.issuer || ""), JSON.stringify(san), String(cert.validFrom || ""), String(cert.validTo || ""), cert.keyType ? String(cert.keyType) : null, typeof cert.keySize === "number" ? cert.keySize : null, JSON.stringify(tlsVersions), JSON.stringify(weak), cert.cipher ? String(cert.cipher) : null, cert.selfSigned ? 1 : 0, cert.chainValid === null || cert.chainValid === undefined ? null : cert.chainValid ? 1 : 0, cert.chainError ? String(cert.chainError) : null, assetId, existing.id);
  } else {
    insertCertificate(orgId, assetId, hostname, port, fp, cert, san, tlsVersions, weak, isDemo, now);
    const changeType = latest ? "replaced" : "first_seen";
    run("INSERT INTO certificate_history (org_id, asset_id, hostname, fingerprint, issuer, valid_to, change_type, observed_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", orgId, assetId, hostname, fp, String(cert.issuer || ""), String(cert.validTo || ""), changeType, now, isDemo);
  }
  // Expiration notification (deduplicated per certificate per 7 days)
  const days = typeof cert.daysRemaining === "number" ? cert.daysRemaining : Math.floor((Date.parse(String(cert.validTo)) - Date.now()) / 86400000);
  if (days >= 0 && days <= 14) {
    const recent = get<{ c: number }>("SELECT COUNT(*) AS c FROM notifications WHERE org_id = ? AND type = 'certificate.expiring' AND title LIKE ? AND created_at > ?", orgId, `%${hostname}%`, new Date(Date.now() - 7 * 86400000).toISOString());
    if (!recent?.c) notifyOrg(orgId, "certificate.expiring", `Certificate for ${hostname} expires in ${days} day(s)`, `The TLS certificate for ${hostname} (port ${port}) expires on ${String(cert.validTo).slice(0, 10)}. Renew and deploy it before it expires.`, { entityType: "certificate", entityId: assetId || undefined, severity: days <= 7 ? "high" : "medium", isDemo: !!isDemo });
  }
}

function insertCertificate(orgId: number, assetId: number | null, hostname: string, port: number, fp: string, cert: Record<string, unknown>, san: unknown[], tlsVersions: unknown[], weak: unknown[], isDemo: number, now: string) {
  run(
    "INSERT INTO certificates (org_id, asset_id, hostname, port, fingerprint_sha256, subject, issuer, san_json, valid_from, valid_to, serial, key_type, key_size, tls_versions_json, weak_protocols_json, cipher, self_signed, chain_valid, chain_errors, first_seen, last_seen, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    orgId, assetId, hostname, port, fp, String(cert.subject || ""), String(cert.issuer || ""), JSON.stringify(san), String(cert.validFrom || ""), String(cert.validTo || ""),
    String(cert.serial || ""), cert.keyType ? String(cert.keyType) : null, typeof cert.keySize === "number" ? cert.keySize : null, JSON.stringify(tlsVersions), JSON.stringify(weak),
    cert.cipher ? String(cert.cipher) : null, cert.selfSigned ? 1 : 0, cert.chainValid === null || cert.chainValid === undefined ? null : cert.chainValid ? 1 : 0, cert.chainError ? String(cert.chainError) : null, now, now, isDemo
  );
}

// ---------------- Main job execution ----------------

export async function executeJob(jobId: number): Promise<void> {
  const job = get<JobRow>("SELECT * FROM scan_jobs WHERE id = ?", jobId);
  if (!job) return;
  if (!["queued", "scheduled", "running"].includes(job.status)) return;
  if (setting("scan_kill_switch", "0") === "1") { failJob(job, "Emergency scan shutdown is active. The scan was not started.", "cancelled"); return; }
  if (job.cancel_requested) { failJob(job, "Scan cancelled before execution.", "cancelled"); return; }

  const orgId = job.org_id;
  const now = nowIso();
  const mainAsset = job.asset_id ? get<AssetRow>("SELECT * FROM assets WHERE id = ? AND org_id = ?", job.asset_id, orgId) : undefined;
  run("UPDATE scan_jobs SET status = 'running', started_at = COALESCE(started_at, ?), attempts = attempts + 1, error = NULL WHERE id = ?", now, jobId);
  setJob(jobId, "validating", 3);
  appendLog(jobId, "info", `Scan started for ${job.target} (${job.target_type}).`);

  const ent = orgEntitlements(orgId);
  let requestedModules: string[] = parseJson<string[]>(job.modules_json, []);
  const modules: string[] = [];
  const checks: CheckResult[] = [];
  const succeededModules = new Set<string>();
  const isDemoOrg = !!get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", orgId)?.is_demo;

  // ---------- Authorization & scope validation (at execution time) ----------
  let resolvedIps: string[] = [];
  if (job.target_type === "domain") {
    if (orgId && isDemoOrg) { failJob(job, "Demo organization data is fictional and cannot be scanned. Register and verify your own domain to run real assessments.", "failed"); return; }
    const scope = canActivelyScanHost(orgId, job.target);
    if (!scope.ok) {
      failJob(job, `Scope validation failed: ${scope.reason}`);
      audit(orgId, null, "scan.blocked", "scan_job", jobId, { target: job.target, reason: scope.reason });
      return;
    }
    const resolved = await resolvePublicIps(job.target);
    if (resolved.blocked.length) {
      failJob(job, "Scope validation failed: target resolves to a private or reserved address. Scanning of internal ranges is not permitted.");
      audit(orgId, null, "scan.blocked", "scan_job", jobId, { target: job.target, reason: "resolves_to_private_address", blocked: resolved.blocked });
      return;
    }
    resolvedIps = resolved.ips;
    appendLog(jobId, "info", `Ownership and scope validated. Resolved public IP(s): ${resolvedIps.join(", ") || "(none)"}.`);
  } else if (job.target_type === "repo") {
    const repo = get<{ id: number; status: string; url: string }>("SELECT id, status, url FROM repositories WHERE org_id = ? AND url = ?", orgId, job.target);
    if (!repo || repo.status !== "verified") { failJob(job, "Scope validation failed: repository ownership is not verified."); return; }
    appendLog(jobId, "info", "Repository ownership verified. Scanning public repository content.");
  } else {
    failJob(job, "Scope validation failed: unsupported target type.");
    return;
  }

  // Plan entitlements
  for (const m of requestedModules) {
    if (!ent.scanModules.includes(m)) {
      checks.push(skipped(m, "plan_entitlement", `Module "${m}" is not included in the current subscription plan and was not run.`));
    } else if (!ALL_MODULES.includes(m as (typeof ALL_MODULES)[number])) {
      checks.push(skipped(m, "unknown_module", `Unknown module "${m}" was skipped.`));
    } else {
      modules.push(m);
    }
  }
  if (!modules.length) {
    persistResults(job, checks);
    run("UPDATE scan_jobs SET status = 'partially_completed', finished_at = ?, progress = 100, summary_json = ? WHERE id = ?", nowIso(), JSON.stringify({ ran: 0 }), jobId);
    appendLog(jobId, "warn", "No runnable modules for this plan.");
    return;
  }
  appendLog(jobId, "info", `Modules: ${modules.join(", ")}.`);

  // ---------- Module execution ----------
  const rootDomain = job.target_type === "domain" ? verifiedDomainForHost(orgId, job.target)?.domain || null : null;
  const firstIp = resolvedIps.find((ip) => !ip.includes(":")) || resolvedIps[0] || null;
  const orgRow = get<{ settings_json: string; is_demo: number }>("SELECT settings_json, is_demo FROM organizations WHERE id = ?", orgId);
  const orgSettings = parseJson<Record<string, unknown>>(orgRow?.settings_json, {});
  const selectorsByDomain = (orgSettings.dkim_selectors as Record<string, string[]> | undefined) || {};
  const dkimSelectors = rootDomain && selectorsByDomain[rootDomain.toLowerCase()] ? selectorsByDomain[rootDomain.toLowerCase()] : [];

  const step = 100 / modules.length;
  let done = 0;
  for (const mod of modules) {
    if (setting("scan_kill_switch", "0") === "1") { failJob(job, "Emergency scan shutdown was activated. The scan was stopped.", "cancelled"); return; }
    if (isCancelled(jobId)) { failJob(job, "Scan cancelled by user.", "cancelled"); return; }
    setJob(jobId, mod, Math.min(95, Math.round(5 + done * step)));
    appendLog(jobId, "info", `Running module: ${mod}.`);
    let modChecks: CheckResult[] = [];
    try {
      modChecks = await runModule(mod, { job, orgId, rootDomain, ips: resolvedIps, firstIp, dkimSelectors, orgSettings, mainAsset, isDemo: isDemoOrg ? 1 : 0, ent, portProfile: job.port_profile });
    } catch (e: unknown) {
      const msg = String((e as Error)?.message || e).slice(0, 300);
      modChecks = [errored(mod, `${mod}_module`, `Module ${mod} failed: ${msg}`)];
      appendLog(jobId, "error", `Module ${mod} error: ${msg}`);
    }
    const hadReal = modChecks.some((c) => ["ok", "finding", "info"].includes(c.status));
    if (hadReal) succeededModules.add(mod);
    appendLog(jobId, "info", `Module ${mod}: ${modChecks.length} check(s), ${modChecks.filter((c) => c.status === "finding").length} with findings, ${modChecks.filter((c) => c.status === "error" || c.status === "unavailable").length} failed/unavailable.`);
    checks.push(...modChecks);
    persistResults(job, modChecks, mainAsset?.id ?? null);
    done++;
  }

  if (isCancelled(jobId)) { failJob(job, "Scan cancelled by user.", "cancelled"); return; }

  // ---------- Findings & change detection ----------
  setJob(jobId, "analyzing", 96);
  syncFindings(job, checks, mainAsset?.id ?? null, succeededModules);

  let changeCount = 0;
  if (mainAsset) {
    const prevState = parseJson<AssetState | null>(mainAsset.state_json, null);
    const currState = extractState(checks);
    const events = computeChanges(prevState, currState);
    changeCount = events.length;
    for (const ev of events) {
      run("INSERT INTO monitoring_events (org_id, asset_id, job_id, event_type, summary, severity, previous_json, current_json, created_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        orgId, mainAsset.id, jobId, ev.type, ev.summary, ev.severity, ev.prev !== undefined ? JSON.stringify(ev.prev) : null, ev.curr !== undefined ? JSON.stringify(ev.curr) : null, nowIso(), job.is_demo);
      if (ev.type === "dns_address_changed" || ev.type === "dns_changed") notifyOrg(orgId, "dns.changed", `Change detected on ${job.target}`, ev.summary, { entityType: "asset", entityId: mainAsset.id, severity: ev.severity, isDemo: !!job.is_demo });
      if (ev.type === "service_new") notifyOrg(orgId, "service.new", `Newly exposed service on ${job.target}`, ev.summary, { entityType: "asset", entityId: mainAsset.id, severity: "high", isDemo: !!job.is_demo });
      if (ev.type === "header_regression") notifyOrg(orgId, "header.regression", `Security header regression on ${job.target}`, ev.summary, { entityType: "asset", entityId: mainAsset.id, severity: "high", isDemo: !!job.is_demo });
    }
    // Disappearance requires repeated misses (default 3 consecutive observations)
    const threshold = Math.max(2, Number(setting("asset_removal_threshold", "3")) || 3);
    const unresolvable = checks.some((c) => (c.findings || []).some((f) => f.code === "dns_unresolvable"));
    if (unresolvable) {
      const misses = mainAsset.miss_count + 1;
      if (misses >= threshold) {
        run("UPDATE assets SET ownership_status = 'historical', removed_at = ?, miss_count = ?, updated_at = ? WHERE id = ?", nowIso(), misses, nowIso(), mainAsset.id);
        if (prevState) {
          run("INSERT INTO monitoring_events (org_id, asset_id, job_id, event_type, summary, severity, created_at, is_demo) VALUES (?, ?, ?, 'asset_removed', ?, 'medium', ?, ?)", orgId, mainAsset.id, jobId, `${job.target} did not resolve in ${misses} consecutive assessments and is classified as historical.`, nowIso(), job.is_demo);
          notifyOrg(orgId, "asset.removed", `Asset classified as historical: ${job.target}`, `The hostname did not resolve in ${misses} consecutive assessments.`, { entityType: "asset", entityId: mainAsset.id, severity: "medium", isDemo: !!job.is_demo });
        }
      } else {
        run("UPDATE assets SET miss_count = ?, updated_at = ? WHERE id = ?", misses, nowIso(), mainAsset.id);
        appendLog(jobId, "warn", `Asset did not resolve. Miss ${misses}/${threshold} before classification as removed. A single failed lookup is not treated as removal.`);
      }
    } else {
      run("UPDATE assets SET state_json = ?, state_hash = ?, last_seen = ?, miss_count = 0, removed_at = NULL, updated_at = ? WHERE id = ?", JSON.stringify(currState), sha(JSON.stringify(currState)), nowIso(), nowIso(), mainAsset.id);
    }
    run("INSERT INTO scan_observations (org_id, asset_id, scan_job_id, module, observed_at, state_hash, state_json) VALUES (?, ?, ?, 'summary', ?, ?, ?)", orgId, mainAsset.id, jobId, nowIso(), sha(JSON.stringify({ prev: prevState, curr: currState })), JSON.stringify({ changes: events.map((e) => e.type), state: currState }));
  }

  // ---------- Finalize ----------
  const errors = checks.filter((c) => c.status === "error" || c.status === "unavailable").length;
  const real = checks.filter((c) => ["ok", "finding", "info"].includes(c.status)).length;
  const findingCount = checks.filter((c) => c.status === "finding").length;
  let status: string;
  if (real === 0 && errors > 0) status = "failed";
  else if (errors > 0) status = "partially_completed";
  else status = "completed";
  const summary = { checks: checks.length, ok: checks.filter((c) => c.status === "ok").length, withFindings: findingCount, errors, unavailable: checks.filter((c) => c.status === "unavailable").length, skipped: checks.filter((c) => c.status === "skipped").length, info: checks.filter((c) => c.status === "info").length, changes: changeCount, modules: modules.filter((m) => succeededModules.has(m)), failedModules: modules.filter((m) => !succeededModules.has(m)) };
  run("UPDATE scan_jobs SET status = ?, finished_at = ?, progress = 100, phase = 'finished', summary_json = ?, error = ? WHERE id = ?", status, nowIso(), JSON.stringify(summary), status === "failed" ? "All checks failed or were unavailable. See scan results for details." : null, jobId);
  appendLog(jobId, status === "failed" ? "error" : "info", `Scan ${status}: ${checks.length} checks, ${errors} failed/unavailable, ${changeCount} changes.`);
  audit(orgId, null, `scan.${status}`, "scan_job", jobId, summary);
  if (status !== "failed") {
    recordScoreSnapshot(orgId, jobId);
    notifyOrg(orgId, "scan.completed", `Scan ${status === "completed" ? "completed" : "partially completed"}: ${job.target}`, `Checks: ${checks.length}. Findings in this run: ${findingCount}. Failed/unavailable checks: ${errors}. Changes detected: ${changeCount}.`, { entityType: "scan_job", entityId: jobId, severity: status === "completed" ? "info" : "medium", isDemo: !!job.is_demo });
  } else {
    failJob({ ...job, status }, "All checks failed or were unavailable. See scan results for details.");
  }
}

function persistResults(job: JobRow, checks: CheckResult[], assetId: number | null = null) {
  const now = nowIso();
  for (const c of checks) {
    run("INSERT INTO scan_results (org_id, scan_job_id, asset_id, module, check_name, status, summary, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      job.org_id, job.id, assetId, c.module, c.check, c.status, (c.summary || "").slice(0, 1000), JSON.stringify(c.details || {}), now);
  }
}

type ModuleCtx = {
  job: JobRow; orgId: number; rootDomain: string | null; ips: string[]; firstIp: string | null; dkimSelectors: string[];
  orgSettings: Record<string, unknown>; mainAsset?: AssetRow; isDemo: number; ent: ReturnType<typeof orgEntitlements>; portProfile: string | null;
};

async function runModule(mod: string, ctx: ModuleCtx): Promise<CheckResult[]> {
  const { job, orgId, mainAsset, isDemo } = ctx;
  switch (mod) {
    case "discovery": {
      if (!ctx.rootDomain || normalizeDomain(job.target) !== ctx.rootDomain) return [skipped("discovery", "discovery_scope", "Passive discovery runs on verified root domains only.")];
      const out = await runDiscovery(ctx.rootDomain);
      const rootAssetId = mainAsset?.id ?? null;
      // Store DNS records for the root asset
      if (rootAssetId) {
        run("DELETE FROM dns_records WHERE org_id = ? AND is_demo = 0 AND domain = ?", orgId, ctx.rootDomain);
        for (const rec of out.records) {
          run("INSERT OR IGNORE INTO dns_records (org_id, asset_id, domain, record_type, name, value, first_seen, last_seen, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", orgId, rootAssetId, ctx.rootDomain, rec.record_type, rec.name, rec.value, nowIso(), nowIso(), isDemo);
        }
      }
      // IP assets for resolved addresses
      for (const ip of out.ips) ensureIpAsset(orgId, ip, "dns_resolution", rootAssetId, isDemo);
      // Newly discovered subdomains: pending verification, never auto-scanned.
      for (const d of out.discoveredHosts) {
        const existing = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'subdomain' AND hostname = ?", orgId, d.hostname);
        if (existing) continue;
        const r = run(
          "INSERT INTO assets (org_id, asset_type, hostname, parent_domain, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, is_demo, created_at, updated_at) VALUES (?, 'subdomain', ?, ?, 'pending', 'in_scope', ?, ?, ?, 'medium', 'internet', ?, ?, ?)",
          orgId, d.hostname, ctx.rootDomain, d.source, nowIso(), nowIso(), isDemo, nowIso(), nowIso()
        );
        if (rootAssetId) addRelationship(orgId, r.lastInsertRowid, rootAssetId, "subdomain_of");
        run("INSERT INTO monitoring_events (org_id, asset_id, job_id, event_type, summary, severity, current_json, created_at, is_demo) VALUES (?, ?, ?, 'asset_new', ?, 'medium', ?, ?, ?)", orgId, r.lastInsertRowid, job.id, `New subdomain discovered through ${d.source}: ${d.hostname}. It is pending verification and will not be scanned until approved.`, JSON.stringify({ hostname: d.hostname, source: d.source }), nowIso(), isDemo);
        notifyOrg(orgId, "asset.new", `New asset discovered: ${d.hostname}`, `Discovered through ${d.source}. Ownership is pending verification. Approve the asset before scanning it.`, { entityType: "asset", entityId: r.lastInsertRowid, severity: "medium", isDemo: !!isDemo });
      }
      return out.checks;
    }
    case "dns": {
      const out = await runDnsChecks(normalizeDomain(job.target), { rootDomain: ctx.rootDomain, dkimSelectors: ctx.dkimSelectors });
      // Store IP assets for the scanned host
      if (normalizeDomain(job.target) === ctx.rootDomain) {
        for (const ip of out.ips) ensureIpAsset(orgId, ip, "dns_resolution", mainAsset?.id ?? null, isDemo);
        if (mainAsset) {
          run("DELETE FROM dns_records WHERE org_id = ? AND is_demo = 0 AND name = ? AND domain = ?", orgId, normalizeDomain(job.target), ctx.rootDomain);
          for (const rec of out.records) {
            run("INSERT OR IGNORE INTO dns_records (org_id, asset_id, domain, record_type, name, value, first_seen, last_seen, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", orgId, mainAsset.id, ctx.rootDomain, rec.record_type, rec.name, rec.value, nowIso(), nowIso(), isDemo);
          }
        }
      } else if (mainAsset) {
        for (const ip of out.ips) ensureIpAsset(orgId, ip, "dns_resolution", mainAsset.id, isDemo);
      }
      return out.checks;
    }
    case "tls": {
      if (!ctx.firstIp) return [skipped("tls", `tls:${job.target}`, "TLS checks skipped: hostname has no public IPv4/IPv6 address.")];
      const inspection = await inspectTls(ctx.firstIp, normalizeDomain(job.target), 443);
      if (!inspection.ok || !inspection.facts || !inspection.checks) {
        return tlsFailureCheck(job.target, 443, inspection.error || "TLS inspection failed.");
      }
      storeCertificate(orgId, mainAsset?.id ?? null, { ...(inspection.facts as unknown as Record<string, unknown>), port: 443 }, isDemo);
      return inspection.checks;
    }
    case "http": {
      if (!ctx.firstIp) return [skipped("http", `http:${job.target}`, "HTTP checks skipped: hostname has no public IP address.")];
      const out = await runHttpChecks(ctx.firstIp, normalizeDomain(job.target), 443);
      return out.checks;
    }
    case "disclosure": {
      if (!ctx.firstIp) return [skipped("disclosure", `security_txt:${job.target}`, "security.txt check skipped: hostname has no public IP address.")];
      const out = await runSecurityTxtChecks(ctx.firstIp, normalizeDomain(job.target));
      return out.checks;
    }
    case "network": {
      const profile = job.port_profile || "web";
      if (!ctx.ent.networkScan) return [skipped("network", "ports", "Network exposure assessment is not included in the current plan.")];
      if (!ctx.ips.length) return [skipped("network", "ports", "Network assessment skipped: hostname has no resolved IP address.")];
      const out: CheckResult[] = [];
      const targets = ctx.ips.slice(0, 3);
      for (const ip of targets) {
        if (!ipAuthorized(orgId, ip)) {
          out.push(skipped("network", `ports:${ip}`, `IP ${ip} is not inside a verified, authorized IP range with a verified asset, so it was not port-scanned. Add and verify the IP range in Authorized IP ranges to enable network exposure checks.`));
          continue;
        }
        const ipAsset = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'ip' AND ip = ?", orgId, ip);
        const res = await scanPorts(ip, profile);
        for (const o of res.open) ensureServiceAsset(orgId, ip, o.port, "tcp", o.service, ipAsset?.id ?? null, isDemo);
        // Remove service assets for ports that were previously open but are now closed (requires the scan to have completed cleanly)
        if (res.closed > 0) {
          const svc = all<{ id: number; port: number }>("SELECT id, port FROM assets WHERE org_id = ? AND asset_type = 'service' AND ip = ? AND removed_at IS NULL", orgId, ip);
          for (const s of svc) {
            if (!res.open.some((o) => o.port === s.port)) run("UPDATE assets SET removed_at = ?, updated_at = ? WHERE id = ?", nowIso(), nowIso(), s.id);
          }
        }
        out.push(...networkChecks(ip, normalizeDomain(job.target), res.open, res));
      }
      return out;
    }
    case "secrets": {
      if (!ctx.ent.secretScan) return [skipped("secrets", "secrets", "Secret exposure detection is not included in the current plan.")];
      if (job.target_type === "repo") {
        const ref = parseRepoUrl(job.target);
        if (!ref) return [errored("secrets", "repo", "Could not parse repository URL.")];
        const out = await scanRepository(ref, job.target);
        run("UPDATE repositories SET last_scanned_at = ? WHERE org_id = ? AND url = ?", nowIso(), orgId, job.target);
        return out.checks;
      }
      // Domain scan: run against all verified repositories of the organization (bounded).
      const repos = all<{ url: string }>("SELECT url FROM repositories WHERE org_id = ? AND status = 'verified' AND is_demo = 0 ORDER BY id LIMIT ?", orgId, Math.min(ctx.ent.maxRepos, 20));
      if (!repos.length) return [skipped("secrets", "secrets", "No verified public repositories are registered for secret exposure scanning.")];
      const out: CheckResult[] = [];
      for (const r of repos) {
        const ref = parseRepoUrl(r.url);
        if (!ref) { out.push(errored("secrets", `repo:${r.url}`, "Unsupported repository URL.")); continue; }
        const res = await scanRepository(ref, r.url);
        out.push(...res.checks);
        run("UPDATE repositories SET last_scanned_at = ? WHERE org_id = ? AND url = ?", nowIso(), orgId, r.url);
      }
      return out;
    }
    default:
      return [skipped(mod, "unknown_module", `Unknown module "${mod}".`)];
  }
}

// ---------------- Scheduler ----------------

export function computeNextRun(frequency: string, intervalHours: number | null, dayOfWeek: number | null, hourUtc: number, from = new Date()): string {
  const d = new Date(from.getTime());
  const h = Math.min(23, Math.max(0, hourUtc || 0));
  if (frequency === "custom") {
    const hrs = Math.max(1, Math.min(720, intervalHours || 24));
    return new Date(d.getTime() + hrs * 3600000).toISOString();
  }
  if (frequency === "daily") {
    const n = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), h, 0, 0));
    if (n.getTime() <= d.getTime()) n.setUTCDate(n.getUTCDate() + 1);
    return n.toISOString();
  }
  if (frequency === "weekly") {
    const target = dayOfWeek === null || dayOfWeek === undefined ? 1 : dayOfWeek;
    const n = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), h, 0, 0));
    let add = (target - n.getUTCDay() + 7) % 7;
    if (add === 0 && n.getTime() <= d.getTime()) add = 7;
    n.setUTCDate(n.getUTCDate() + add);
    return n.toISOString();
  }
  // monthly
  const n = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1, h, 0, 0));
  return n.toISOString();
}

export function tickScheduler(): { queued: number; schedulesRun: number; expired: number } {
  const now = new Date();
  const nowIsoStr = now.toISOString();
  let queued = 0;
  let schedulesRun = 0;
  let expired = 0;

  // Promote scheduled jobs that are due
  const due = all<{ id: number }>("SELECT id FROM scan_jobs WHERE status = 'scheduled' AND scheduled_for IS NOT NULL AND scheduled_for <= ? AND cancel_requested = 0", nowIsoStr);
  for (const j of due) { run("UPDATE scan_jobs SET status = 'queued' WHERE id = ? AND status = 'scheduled'", j.id); queued++; }

  // Monitoring schedules
  const schedules = all<{ id: number; org_id: number; name: string; frequency: string; interval_hours: number | null; day_of_week: number | null; hour_utc: number; modules_json: string; created_by: number | null; is_demo: number }>(
    "SELECT * FROM monitoring_schedules WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?", nowIsoStr
  );
  for (const s of schedules) {
    const ent = orgEntitlements(s.org_id);
    const next = computeNextRun(s.frequency, s.interval_hours, s.day_of_week, s.hour_utc, now);
    run("UPDATE monitoring_schedules SET last_run_at = ?, next_run_at = ? WHERE id = ?", nowIsoStr, next, s.id);
    if (!ent.monitoring) { audit(s.org_id, s.created_by, "schedule.skipped", "monitoring_schedule", s.id, { reason: "monitoring not in plan" }); continue; }
    if (setting("scan_kill_switch", "0") === "1") continue;
    const org = get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", s.org_id);
    if (org?.is_demo) continue; // fictional demo data is never scanned
    const assets = all<{ id: number; hostname: string }>("SELECT id, hostname FROM assets WHERE org_id = ? AND asset_type IN ('domain','subdomain') AND ownership_status = 'verified' AND scope_status = 'in_scope' AND removed_at IS NULL AND hostname IS NOT NULL ORDER BY id LIMIT 25", s.org_id);
    let created = 0;
    for (const a of assets) {
      if (!canActivelyScanHost(s.org_id, a.hostname).ok) continue;
      run("INSERT INTO scan_jobs (org_id, asset_id, target, target_type, modules_json, status, requested_by, trigger_source, is_demo, created_at) VALUES (?, ?, ?, 'domain', ?, 'queued', ?, 'schedule', 0, ?)", s.org_id, a.id, a.hostname, s.modules_json, s.created_by, nowIso());
      created++; queued++;
    }
    schedulesRun++;
    audit(s.org_id, s.created_by, "schedule.run", "monitoring_schedule", s.id, { assets: created, next });
  }

  // Verification expiry
  const expDomains = all<{ id: number; org_id: number; domain: string }>("SELECT id, org_id, domain FROM verified_domains WHERE status = 'verified' AND expires_at IS NOT NULL AND expires_at < ?", nowIsoStr);
  for (const d of expDomains) {
    run("UPDATE verified_domains SET status = 'expired' WHERE id = ?", d.id);
    audit(d.org_id, null, "domain.verification_expired", "verified_domain", d.id, { domain: d.domain });
    notifyOrg(d.org_id, "authorization.expiring", `Domain verification expired: ${d.domain}`, `Ownership verification for ${d.domain} has expired. Active scans for this domain are blocked until it is verified again.`, { entityType: "domain", entityId: d.id, severity: "high" });
    expired++;
  }
  const soon = new Date(Date.now() + 14 * 86400000).toISOString();
  const expSoon = all<{ id: number; org_id: number; domain: string; expires_at: string }>("SELECT id, org_id, domain, expires_at FROM verified_domains WHERE status = 'verified' AND expires_at IS NOT NULL AND expires_at >= ? AND expires_at <= ?", nowIsoStr, soon);
  for (const d of expSoon) {
    const recent = get<{ c: number }>("SELECT COUNT(*) AS c FROM notifications WHERE org_id = ? AND type = 'authorization.expiring' AND entity_type = 'domain' AND entity_id = ? AND created_at > ?", d.org_id, d.id, new Date(Date.now() - 3 * 86400000).toISOString());
    if (!recent?.c) notifyOrg(d.org_id, "authorization.expiring", `Domain verification expires soon: ${d.domain}`, `Ownership verification for ${d.domain} expires on ${d.expires_at.slice(0, 10)}. Re-verify to keep monitoring active.`, { entityType: "domain", entityId: d.id, severity: "medium" });
  }
  const expRanges = all<{ id: number; org_id: number; cidr: string }>("SELECT id, org_id, cidr FROM authorized_ip_ranges WHERE status = 'verified' AND expires_at IS NOT NULL AND expires_at < ?", nowIsoStr);
  for (const r of expRanges) {
    run("UPDATE authorized_ip_ranges SET status = 'expired' WHERE id = ?", r.id);
    audit(r.org_id, null, "iprange.authorization_expired", "authorized_ip_range", r.id, { cidr: r.cidr });
    notifyOrg(r.org_id, "authorization.expiring", `IP range authorization expired: ${r.cidr}`, `Authorization for ${r.cidr} has expired. Network exposure scans for this range are blocked.`, { entityType: "iprange", entityId: r.id, severity: "high" });
  }

  // Overdue remediation tasks
  const today = nowIsoStr.slice(0, 10);
  const overdue = all<{ id: number; org_id: number; title: string; due_date: string }>("SELECT id, org_id, title, due_date FROM remediation_tasks WHERE status NOT IN ('done','cancelled') AND due_date IS NOT NULL AND due_date < ?", today);
  for (const t of overdue) {
    const recent = get<{ c: number }>("SELECT COUNT(*) AS c FROM notifications WHERE org_id = ? AND type = 'remediation.overdue' AND entity_type = 'task' AND entity_id = ? AND created_at > ?", t.org_id, t.id, new Date(Date.now() - 86400000).toISOString());
    if (!recent?.c) notifyOrg(t.org_id, "remediation.overdue", `Remediation task overdue: ${t.title}`, `The task was due on ${t.due_date}.`, { entityType: "task", entityId: t.id, severity: "medium" });
  }

  tick();
  return { queued, schedulesRun, expired };
}

export function startScheduler() {
  if (globalThis.__cfwSchedulerStarted) return;
  globalThis.__cfwSchedulerStarted = true;
  const run = () => {
    try { tickScheduler(); } catch (e) { console.error("[scheduler] error", e); }
  };
  setTimeout(run, 4000);
  setInterval(run, 60000).unref?.();
}
