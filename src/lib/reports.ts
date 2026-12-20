// Reporting engine: reproducible snapshots + JSON, CSV, PDF, DOCX, XLSX export.
import { PDFDocument, rgb, type PDFFont, type PDFPage } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";
import { readFileSync } from "node:fs";
import path from "node:path";
import { Document, Packer, Paragraph, TextRun, HeadingLevel, Table, TableRow, TableCell, WidthType, AlignmentType } from "docx";
import { zipSync, strToU8 } from "fflate";
import { all, get, run, nowIso, parseJson } from "./db";
import { computePosture, type PostureResult } from "./scoring";
import { translator, type TFunc } from "@/i18n";

// Removes characters that are not valid in XML 1.0 text. All other Unicode characters are kept as-is.
function stripControl(x: string): string {
  return x.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "");
}

// Unicode font used for PDF output so every supported language (including Turkish) and punctuation render correctly.
let pdfFontCache: { regular: Uint8Array; bold: Uint8Array } | null = null;
function loadPdfFonts(): { regular: Uint8Array; bold: Uint8Array } {
  if (!pdfFontCache) {
    const dir = path.join(process.cwd(), "assets", "fonts");
    pdfFontCache = {
      regular: new Uint8Array(readFileSync(path.join(dir, "DejaVuSans.ttf"))),
      bold: new Uint8Array(readFileSync(path.join(dir, "DejaVuSans-Bold.ttf"))),
    };
  }
  return pdfFontCache;
}

export const REPORT_TYPES = ["attack_surface", "domain", "dns", "email_auth", "tls", "network", "http", "secrets", "disclosure", "executive", "remediation", "monitoring", "comparison"] as const;
export type ReportType = (typeof REPORT_TYPES)[number];
export const REPORT_FORMATS = ["json", "csv", "pdf", "docx", "xlsx"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

const TYPE_CATEGORIES: Record<ReportType, string[] | null> = {
  attack_surface: null, domain: null, dns: ["dns_misconfiguration"], email_auth: ["email_authentication"],
  tls: ["tls_weakness", "certificate_expiration"], network: ["network_exposure"], http: ["http_security"],
  secrets: ["secret_exposure"], disclosure: ["vulnerability_disclosure"], executive: null,
  remediation: null, monitoring: null, comparison: null,
};

type FindingRow = {
  id: number; asset_label: string | null; category: string; code: string; title: string; description: string; severity: string;
  confidence: string; business_impact: string | null; technical_impact: string | null; exploitability: string | null; evidence: string | null;
  remediation: string | null; remediation_steps_json: string; references_json: string; risk_score: number; risk_reason: string | null;
  status: string; first_detected: string; last_observed: string; resolved_at: string | null;
};

export type ReportSnapshot = {
  meta: { type: ReportType; title: string; assessmentId: string; generatedAt: string; locale: string; version: number; isDemo: boolean; orgName: string; orgLegal: string; generatedBy: string; periodFrom: string | null; periodTo: string | null; brandName: string | null; footerText: string | null };
  posture: PostureResult;
  scope: { domains: { domain: string; status: string; verified_at: string | null; expires_at: string | null }[]; ipRanges: { cidr: string; status: string; expires_at: string | null }[]; repositories: { url: string; status: string }[] };
  profiles: string[];
  limitations: string[];
  findings: FindingRow[];
  assets: { asset_type: string; hostname: string | null; ip: string | null; port: number | null; ownership_status: string; discovery_source: string | null; first_seen: string; last_seen: string }[];
  certificates: { hostname: string; issuer: string | null; valid_to: string | null; valid_from: string | null; days_left: number | null; self_signed: number; tls_versions_json: string }[];
  tasks: { id: number; title: string; status: string; priority: string; due_date: string | null; team: string | null; assignee: string | null; finding_title: string | null }[];
  events: { created_at: string; event_type: string; summary: string; severity: string }[];
  scores: { captured_at: string; score: number; grade: string | null }[];
  stats: { total: number; bySeverity: Record<string, number>; byStatus: Record<string, number>; newInPeriod: number; resolvedInPeriod: number; openCritical: number; openHigh: number };
};

export function buildSnapshot(orgId: number, type: ReportType, opts: { locale: string; userId: number | null; periodFrom?: string | null; periodTo?: string | null }): ReportSnapshot {
  const t = translator(opts.locale);
  const org = get<{ name: string; legal_name: string | null; is_demo: number; settings_json: string; brand_json: string }>("SELECT name, legal_name, is_demo, settings_json, brand_json FROM organizations WHERE id = ?", orgId);
  if (!org) throw new Error("Organization not found");
  const user = opts.userId ? get<{ name: string; email: string }>("SELECT name, email FROM users WHERE id = ?", opts.userId) : null;
  const brand = parseJson<{ report_brand?: string; report_footer?: string }>(org.brand_json, {});
  const demoClause = org.is_demo ? "" : " AND is_demo = 0";
  const cats = TYPE_CATEGORIES[type];
  const now = new Date();
  const to = opts.periodTo || now.toISOString();
  const from = opts.periodFrom || new Date(now.getTime() - 30 * 86400000).toISOString();

  let findings = all<FindingRow>(`SELECT id, asset_label, category, code, title, description, severity, confidence, business_impact, technical_impact, exploitability, evidence, remediation, remediation_steps_json, references_json, risk_score, risk_reason, status, first_detected, last_observed, resolved_at FROM findings WHERE org_id = ?${demoClause} ORDER BY risk_score DESC`, orgId);
  if (cats) findings = findings.filter((f) => cats.includes(f.category));
  if (type === "remediation") findings = findings.filter((f) => ["new", "open", "acknowledged", "in_progress", "reopened", "accepted_risk"].includes(f.status));

  const assets = all<ReportSnapshot["assets"][number]>("SELECT asset_type, hostname, ip, port, ownership_status, discovery_source, first_seen, last_seen FROM assets WHERE org_id = ? AND removed_at IS NULL ORDER BY asset_type, hostname", orgId);
  const certificates = all<{ hostname: string; issuer: string | null; valid_to: string | null; valid_from: string | null; self_signed: number; tls_versions_json: string }>("SELECT hostname, issuer, valid_to, valid_from, self_signed, tls_versions_json FROM certificates WHERE org_id = ? ORDER BY valid_to ASC", orgId)
    .map((c) => ({ ...c, days_left: c.valid_to ? Math.floor((Date.parse(c.valid_to) - now.getTime()) / 86400000) : null }));
  const tasks = all<{ id: number; title: string; status: string; priority: string; due_date: string | null; team: string | null; assignee: string | null; finding_title: string | null }>(
    "SELECT rt.id, rt.title, rt.status, rt.priority, rt.due_date, rt.team, u.name AS assignee, f.title AS finding_title FROM remediation_tasks rt LEFT JOIN users u ON u.id = rt.assignee_user_id LEFT JOIN findings f ON f.id = rt.finding_id WHERE rt.org_id = ? ORDER BY rt.created_at DESC", orgId
  );
  const events = all<{ created_at: string; event_type: string; summary: string; severity: string }>("SELECT created_at, event_type, summary, severity FROM monitoring_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", orgId);
  const scores = all<{ captured_at: string; score: number; grade: string | null }>("SELECT captured_at, score, grade FROM score_history WHERE org_id = ? ORDER BY captured_at ASC LIMIT 100", orgId);
  const scope = {
    domains: all<{ domain: string; status: string; verified_at: string | null; expires_at: string | null }>("SELECT domain, status, verified_at, expires_at FROM verified_domains WHERE org_id = ? ORDER BY domain", orgId),
    ipRanges: all<{ cidr: string; status: string; expires_at: string | null }>("SELECT cidr, status, expires_at FROM authorized_ip_ranges WHERE org_id = ? ORDER BY cidr", orgId),
    repositories: all<{ url: string; status: string }>("SELECT url, status FROM repositories WHERE org_id = ? ORDER BY url", orgId),
  };
  const profiles = all<{ name: string }>("SELECT DISTINCT sp.name FROM scan_jobs sj JOIN scan_profiles sp ON sp.id = sj.profile_id WHERE sj.org_id = ? AND sj.status IN ('completed','partially_completed')", orgId).map((p) => p.name);
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byStatus: Record<string, number> = {};
  for (const f of findings) { bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1; byStatus[f.status] = (byStatus[f.status] || 0) + 1; }
  const posture = computePosture(orgId);
  const date = now.toISOString().slice(0, 10).replace(/-/g, "");
  const assessmentId = `CFW-${orgId}-${date}-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
  const version = (get<{ v: number }>("SELECT COALESCE(MAX(version), 0) AS v FROM reports WHERE org_id = ? AND type = ?", orgId, type)?.v ?? 0) + 1;

  return {
    meta: {
      type, title: t(`reports.type.${type}`), assessmentId, generatedAt: now.toISOString(), locale: opts.locale, version,
      isDemo: !!org.is_demo, orgName: org.name, orgLegal: org.legal_name || org.name, generatedBy: user ? `${user.name} <${user.email}>` : "System",
      periodFrom: from, periodTo: to,
      brandName: type !== "remediation" ? brand.report_brand || null : brand.report_brand || null,
      footerText: brand.report_footer || null,
    },
    posture, scope, profiles,
    limitations: [
      "External, non-intrusive assessment only. No exploitation, brute force, credential testing, denial-of-service or destructive testing was performed.",
      "Redacted values are withheld: discovered secrets are masked and never stored or transmitted in full.",
      "Passive discovery is partial: a hostname absent from Certificate Transparency logs or DNS answers is not proven absent.",
      "Network exposure checks are limited to verified, authorized IP ranges and the selected port profile.",
      "Service identification relies on ports and passive banners. No version-based vulnerability detection or CVSS score is invented.",
      "Results reflect the state of external systems at the assessment time. The External Security Posture Score is an indicator, not a certification or guarantee of security.",
    ],
    findings, assets, certificates, tasks, events, scores,
    stats: {
      total: findings.length, bySeverity, byStatus,
      newInPeriod: findings.filter((f) => f.first_detected >= from && f.first_detected <= to).length,
      resolvedInPeriod: findings.filter((f) => f.resolved_at && f.resolved_at >= from && f.resolved_at <= to).length,
      openCritical: findings.filter((f) => f.severity === "critical" && !["resolved", "false_positive", "accepted_risk"].includes(f.status)).length,
      openHigh: findings.filter((f) => f.severity === "high" && !["resolved", "false_positive", "accepted_risk"].includes(f.status)).length,
    },
  };
}

export function createReport(orgId: number, type: ReportType, format: ReportFormat, opts: { locale: string; userId: number | null; periodFrom?: string | null; periodTo?: string | null }): { id: number; snapshot: ReportSnapshot } {
  const snapshot = buildSnapshot(orgId, type, opts);
  const r = run(
    "INSERT INTO reports (org_id, type, title, format, locale, version, assessment_id, period_from, period_to, created_by, snapshot_json, is_demo, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    orgId, type, snapshot.meta.title, format, opts.locale, snapshot.meta.version, snapshot.meta.assessmentId, snapshot.meta.periodFrom, snapshot.meta.periodTo, opts.userId, JSON.stringify(snapshot), snapshot.meta.isDemo ? 1 : 0, nowIso()
  );
  return { id: r.lastInsertRowid, snapshot };
}

// ---------------- Executive summary generator ----------------

export function buildSummary(s: ReportSnapshot, t: TFunc): string[] {
  const org = s.meta.orgName;
  const sc = s.posture.score;
  const p: string[] = [];
  if (s.meta.isDemo) p.push(t("reports.fictional"));
  p.push(
    sc === null
      ? `${org}: no completed assessment coverage is available yet. Run a verified scan to establish an External Security Posture Score.`
      : `${org} has an External Security Posture Score of ${sc}/100 (grade ${s.posture.grade}) based on ${s.posture.coverage.percent}% assessment coverage (confidence: ${s.posture.confidence}).`
  );
  p.push(`${s.findings.length} finding(s) are included in this report: ${s.stats.bySeverity.critical || 0} critical, ${s.stats.bySeverity.high || 0} high, ${s.stats.bySeverity.medium || 0} medium, ${s.stats.bySeverity.low || 0} low and ${s.stats.bySeverity.info || 0} informational. In the reporting period ${s.stats.newInPeriod} finding(s) were first detected and ${s.stats.resolvedInPeriod} were resolved.`);
  if (s.stats.openCritical > 0) p.push(`${s.stats.openCritical} open critical finding(s) require immediate attention regardless of the overall score.`);
  else if (s.stats.openHigh > 0) p.push(`${s.stats.openHigh} open high-severity finding(s) should be scheduled for remediation in the near term.`);
  const top = s.findings.filter((f) => !["resolved", "false_positive"].includes(f.status)).slice(0, 3);
  if (top.length) p.push(`Highest-priority items: ${top.map((f) => `${f.title} (${f.severity}, risk ${f.risk_score})`).join("; ")}.`);
  p.push("The External Security Posture Score is a weighted indicator based on observed exposures within assessed coverage. It is not a certification or a guarantee of security.");
  return p;
}

// ---------------- CSV ----------------

function csvEscape(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function renderCsv(s: ReportSnapshot, t: TFunc): string {
  const lines: string[] = [];
  lines.push([t("reports.assessment_id"), s.meta.assessmentId, t("reports.generated_on"), s.meta.generatedAt].map(csvEscape).join(","));
  lines.push([t("common.organization"), s.meta.orgName, t("dash.kpi.score"), s.posture.score === null ? t("dash.not_assessed") : `${s.posture.score} (${s.posture.grade})`].map(csvEscape).join(","));
  if (s.meta.isDemo) lines.push(csvEscape(t("reports.fictional")));
  lines.push("");
  lines.push([t("common.severity"), t("common.category"), t("common.status"), t("common.asset"), t("common.title"), t("common.risk_score"), t("common.confidence"), t("findings.exploitability"), t("findings.first_detected"), t("findings.last_observed"), t("common.description"), t("common.evidence"), t("findings.remediation")].map(csvEscape).join(","));
  for (const f of s.findings) {
    lines.push([f.severity, f.category, f.status, f.asset_label || "", f.title, f.risk_score, f.confidence, f.exploitability || "", f.first_detected, f.last_observed, f.description, f.evidence || "", f.remediation || ""].map(csvEscape).join(","));
  }
  return "\uFEFF" + lines.join("\r\n");
}

// ---------------- PDF ----------------

const NAVY = rgb(0.043, 0.071, 0.125);
const CYAN = rgb(0.133, 0.827, 0.933);
const SLATE = rgb(0.32, 0.38, 0.46);
const RED = rgb(0.86, 0.15, 0.15);
const AMBER = rgb(0.85, 0.52, 0.04);
const GREEN = rgb(0.06, 0.6, 0.36);

function sevColor(sev: string) {
  return sev === "critical" ? RED : sev === "high" ? rgb(0.9, 0.3, 0.1) : sev === "medium" ? AMBER : sev === "low" ? rgb(0.2, 0.45, 0.8) : SLATE;
}

export async function renderPdf(s: ReportSnapshot, t: TFunc): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.setTitle(`${s.meta.title} - ${s.meta.orgName}`);
  doc.setAuthor(s.meta.brandName || "CyberForWhat");
  doc.setSubject(s.meta.assessmentId);
  doc.setCreationDate(new Date(s.meta.generatedAt));
  doc.registerFontkit(fontkit);
  const fontBytes = loadPdfFonts();
  const font = await doc.embedFont(fontBytes.regular, { subset: true });
  const bold = await doc.embedFont(fontBytes.bold, { subset: true });
  const W = 595.28, H = 841.89, M = 48;
  let page: PDFPage = doc.addPage([W, H]);
  let y = H - M;
  let pageNo = 1;
  const clean = (x: string) => stripControl(x);

  const footer = () => {
    page.drawText(clean(s.meta.footerText || "CyberForWhat — Confidential security assessment"), { x: M, y: 24, size: 7.5, font, color: SLATE });
    page.drawText(`${t("reports.page")} ${pageNo} · ${s.meta.assessmentId}`, { x: W - M - 150, y: 24, size: 7.5, font, color: SLATE });
    page.drawLine({ start: { x: M, y: 36 }, end: { x: W - M, y: 36 }, thickness: 0.5, color: rgb(0.85, 0.88, 0.92) });
  };
  const newPage = () => {
    footer();
    page = doc.addPage([W, H]);
    pageNo++;
    y = H - M;
  };
  const ensure = (need: number) => { if (y - need < 56) newPage(); };
  const wrap = (text: string, f: PDFFont, size: number, maxW: number): string[] => {
    const out: string[] = [];
    for (const para of clean(text).split(/\r?\n/)) {
      const words = para.split(/\s+/).filter(Boolean);
      let line = "";
      for (const w of words) {
        const test = line ? line + " " + w : w;
        if (f.widthOfTextAtSize(test, size) > maxW && line) { out.push(line); line = w; }
        else line = test;
      }
      out.push(line);
    }
    return out;
  };
  const text = (str: string, opts: { size?: number; bold?: boolean; color?: ReturnType<typeof rgb>; indent?: number; gap?: number } = {}) => {
    const size = opts.size ?? 9.5;
    const f = opts.bold ? bold : font;
    const lines = wrap(str, f, size, W - M * 2 - (opts.indent || 0));
    for (const ln of lines) {
      ensure(size + 4);
      page.drawText(ln, { x: M + (opts.indent || 0), y: y - size, size, font: f, color: opts.color || NAVY });
      y -= size + 3.2;
    }
    y -= opts.gap ?? 4;
  };
  const heading = (str: string) => { ensure(34); y -= 6; page.drawText(clean(str), { x: M, y: y - 14, size: 14, font: bold, color: NAVY }); y -= 24; page.drawLine({ start: { x: M, y: y + 2 }, end: { x: M + 46, y: y + 2 }, thickness: 2, color: CYAN }); y -= 8; };

  // Cover header band
  page.drawRectangle({ x: 0, y: H - 128, width: W, height: 128, color: NAVY });
  page.drawRectangle({ x: 0, y: H - 132, width: W, height: 4, color: CYAN });
  page.drawText(clean(s.meta.brandName || "CyberForWhat"), { x: M, y: H - 52, size: 20, font: bold, color: rgb(1, 1, 1) });
  page.drawText(clean(s.meta.title), { x: M, y: H - 78, size: 12, font: bold, color: CYAN });
  page.drawText(clean(`${s.meta.orgName}  ·  ${s.meta.assessmentId}`), { x: M, y: H - 98, size: 9, font, color: rgb(0.82, 0.87, 0.93) });
  page.drawText(clean(`${t("reports.generated_on")}: ${s.meta.generatedAt.slice(0, 19).replace("T", " ")} UTC  ·  ${t("reports.version")} ${s.meta.version}`), { x: M, y: H - 114, size: 8, font, color: rgb(0.7, 0.77, 0.85) });
  y = H - 150;

  if (s.meta.isDemo) {
    page.drawRectangle({ x: M, y: y - 24, width: W - M * 2, height: 26, color: rgb(1, 0.95, 0.8) });
    page.drawText(clean(t("reports.fictional")), { x: M + 8, y: y - 15, size: 9, font: bold, color: AMBER });
    y -= 38;
  }

  // Score strip
  const cardW = (W - M * 2 - 24) / 4;
  const cards: [string, string, ReturnType<typeof rgb>][] = [
    [t("dash.kpi.score"), s.posture.score === null ? "—" : `${s.posture.score} (${s.posture.grade})`, NAVY],
    [t("reports.key_findings"), String(s.stats.total), NAVY],
    [t("sev.critical"), String(s.stats.bySeverity.critical || 0), RED],
    [t("sev.high"), String(s.stats.bySeverity.high || 0), AMBER],
  ];
  cards.forEach((c, i) => {
    const x = M + i * (cardW + 8);
    page.drawRectangle({ x, y: y - 46, width: cardW, height: 48, color: rgb(0.95, 0.97, 0.99), borderColor: rgb(0.86, 0.9, 0.94), borderWidth: 0.5 });
    page.drawText(clean(c[0]), { x: x + 8, y: y - 14, size: 7, font, color: SLATE });
    page.drawText(clean(c[1]), { x: x + 8, y: y - 34, size: 14, font: bold, color: c[2] });
  });
  y -= 66;

  heading(t("reports.executive_summary"));
  buildSummary(s, t).forEach((p) => text(p));

  heading(t("reports.scope"));
  if (s.scope.domains.length) text(`${t("assets.verified_domains")}: ${s.scope.domains.map((d) => `${d.domain} (${d.status})`).join(", ")}`);
  if (s.scope.ipRanges.length) text(`${t("assets.ip_ranges")}: ${s.scope.ipRanges.map((r) => `${r.cidr} (${r.status})`).join(", ")}`);
  if (s.scope.repositories.length) text(`${t("repos.title")}: ${s.scope.repositories.map((r) => `${r.url} (${r.status})`).join(", ")}`);
  if (!s.scope.domains.length && !s.scope.ipRanges.length) text("No verified scope records.");
  if (s.profiles.length) text(`${t("reports.profile")}: ${s.profiles.join(", ")}`);

  heading(t("reports.severity_distribution"));
  text(`${t("sev.critical")}: ${s.stats.bySeverity.critical || 0} · ${t("sev.high")}: ${s.stats.bySeverity.high || 0} · ${t("sev.medium")}: ${s.stats.bySeverity.medium || 0} · ${t("sev.low")}: ${s.stats.bySeverity.low || 0} · ${t("sev.info")}: ${s.stats.bySeverity.info || 0}`);

  if (s.meta.type === "monitoring" || s.meta.type === "executive" || s.meta.type === "comparison") {
    heading(t("reports.historical_comparison"));
    text(`New in period: ${s.stats.newInPeriod} · Resolved in period: ${s.stats.resolvedInPeriod} · Detected changes: ${s.events.length}`);
    if (s.scores.length) text(`Score history: ${s.scores.slice(-8).map((x) => `${x.captured_at.slice(0, 10)}: ${x.score}`).join(" → ")}`);
  }

  heading(t("reports.key_findings"));
  if (!s.findings.length) text(t("reports.no_findings_scope"));
  for (const f of s.findings.slice(0, 60)) {
    ensure(76);
    page.drawRectangle({ x: M, y: y - 4, width: 4, height: 30, color: sevColor(f.severity) });
    text(`${f.severity.toUpperCase()} · ${f.title}`, { bold: true, size: 10, indent: 10, gap: 0 });
    text(`${t("common.asset")}: ${f.asset_label || "—"} · ${t("common.status")}: ${f.status} · ${t("common.risk_score")}: ${f.risk_score} · ${t("common.confidence")}: ${f.confidence}`, { size: 8, color: SLATE, indent: 10, gap: 2 });
    text(f.description, { size: 8.6, indent: 10, gap: 1 });
    if (f.business_impact) text(`${t("findings.business_impact")}: ${f.business_impact}`, { size: 8.4, indent: 10, gap: 1 });
    if (f.remediation) text(`${t("findings.remediation")}: ${f.remediation}`, { size: 8.4, indent: 10, gap: 1 });
    const steps = parseJson<string[]>(f.remediation_steps_json, []);
    steps.slice(0, 6).forEach((st, i) => text(`${i + 1}. ${st}`, { size: 8.2, indent: 16, gap: 0 }));
    text(`${t("findings.risk_reason")}: ${f.risk_reason || ""}`, { size: 7.4, color: SLATE, indent: 10, gap: 0 });
    y -= 8;
  }

  if (s.meta.type === "remediation" || s.meta.type === "executive") {
    heading(t("findings.tasks"));
    if (!s.tasks.length) text("No remediation tasks recorded.");
    s.tasks.slice(0, 30).forEach((tk) => text(`[${tk.status}] ${tk.title}${tk.due_date ? ` — ${t("common.due_date")}: ${tk.due_date}` : ""}${tk.assignee ? ` — ${tk.assignee}` : ""}`, { size: 8.6, indent: 4 }));
  }

  heading(t("reports.limitations"));
  s.limitations.forEach((l) => text(`• ${l}`, { size: 8.4 }));

  heading(t("reports.conclusion"));
  text(scSummary(s, t), { size: 9 });
  footer();
  return await doc.save();
}

function scSummary(s: ReportSnapshot, t: TFunc): string {
  const open = s.stats.openCritical + s.stats.openHigh;
  if (!s.findings.length) return "No findings were recorded for this report scope. This reflects the assessed checks only and does not prove the absence of vulnerabilities.";
  if (s.stats.openCritical > 0) return `${t("dash.critical_banner", { n: s.stats.openCritical })} Remediate critical exposures first, then re-scan to verify the fix.`;
  if (open > 0) return "Address the high-severity findings first, confirm each fix with a new scan, and keep monitoring schedules active to detect regressions.";
  return "No critical or high open findings are recorded for this scope. Continue scheduled monitoring to detect new exposures and configuration drift.";
}

// ---------------- DOCX ----------------

export async function renderDocx(s: ReportSnapshot, t: TFunc): Promise<Uint8Array> {
  const children: (Paragraph | Table)[] = [];
  const P = (text: string, opts: { bold?: boolean; size?: number; color?: string; heading?: (typeof HeadingLevel)[keyof typeof HeadingLevel] } = {}) =>
    new Paragraph({ heading: opts.heading, spacing: { after: 120 }, children: [new TextRun({ text: stripControl(text), bold: opts.bold, size: opts.size ?? 20, color: opts.color })] });
  children.push(P(s.meta.brandName || "CyberForWhat", { bold: true, size: 40, color: "0EA5C6" }));
  children.push(P(s.meta.title, { heading: HeadingLevel.HEADING_1 }));
  children.push(P(`${s.meta.orgName} · ${s.meta.assessmentId} · ${s.meta.generatedAt.slice(0, 19).replace("T", " ")} UTC · ${t("reports.version")} ${s.meta.version}`));
  if (s.meta.isDemo) children.push(P(t("reports.fictional"), { bold: true, color: "B45309" }));
  children.push(P(t("reports.executive_summary"), { heading: HeadingLevel.HEADING_2 }));
  buildSummary(s, t).forEach((p) => children.push(P(p)));
  children.push(new Table({ width: { size: 100, type: WidthType.PERCENTAGE }, rows: [
    new TableRow({ children: [t("dash.kpi.score"), t("reports.key_findings"), t("sev.critical"), t("sev.high")].map((h) => new TableCell({ children: [P(h, { bold: true })] })) }),
    new TableRow({ children: [s.posture.score === null ? "—" : `${s.posture.score} (${s.posture.grade})`, String(s.stats.total), String(s.stats.bySeverity.critical || 0), String(s.stats.bySeverity.high || 0)].map((v) => new TableCell({ children: [P(v)] })) }),
  ] }));
  children.push(P(t("reports.scope"), { heading: HeadingLevel.HEADING_2 }));
  children.push(P(`${t("assets.verified_domains")}: ${s.scope.domains.map((d) => `${d.domain} (${d.status})`).join(", ") || "—"}`));
  if (s.scope.ipRanges.length) children.push(P(`${t("assets.ip_ranges")}: ${s.scope.ipRanges.map((r) => `${r.cidr} (${r.status})`).join(", ")}`));
  if (s.profiles.length) children.push(P(`${t("reports.profile")}: ${s.profiles.join(", ")}`));
  children.push(P(t("reports.key_findings"), { heading: HeadingLevel.HEADING_2 }));
  if (!s.findings.length) children.push(P(t("reports.no_findings_scope")));
  for (const f of s.findings) {
    children.push(P(`${f.severity.toUpperCase()} — ${f.title}`, { bold: true, size: 24 }));
    children.push(P(`${t("common.asset")}: ${f.asset_label || "—"} · ${t("common.status")}: ${f.status} · ${t("common.risk_score")}: ${f.risk_score} · ${t("common.confidence")}: ${f.confidence} · ${t("findings.first_detected")}: ${f.first_detected.slice(0, 10)}`));
    children.push(P(f.description));
    if (f.business_impact) children.push(P(`${t("findings.business_impact")}: ${f.business_impact}`));
    if (f.evidence) children.push(P(`${t("common.evidence")}: ${f.evidence}`));
    if (f.remediation) children.push(P(`${t("findings.remediation")}: ${f.remediation}`));
    parseJson<string[]>(f.remediation_steps_json, []).forEach((st, i) => children.push(P(`${i + 1}. ${st}`)));
    if (f.risk_reason) children.push(P(`${t("findings.risk_reason")}: ${f.risk_reason}`, { size: 16, color: "64748B" }));
  }
  if (s.tasks.length && (s.meta.type === "remediation" || s.meta.type === "executive")) {
    children.push(P(t("findings.tasks"), { heading: HeadingLevel.HEADING_2 }));
    children.push(new Table({ width: { size: 100, type: WidthType.PERCENTAGE }, rows: [
      new TableRow({ children: [t("common.name"), t("common.status"), t("findings.task_priority"), t("common.due_date"), t("findings.task_assignee")].map((h) => new TableCell({ children: [P(h, { bold: true })] })) }),
      ...s.tasks.map((tk) => new TableRow({ children: [tk.title, tk.status, tk.priority, tk.due_date || "—", tk.assignee || "—"].map((v) => new TableCell({ children: [P(String(v))] })) })),
    ] }));
  }
  if (s.meta.type === "monitoring" || s.meta.type === "comparison") {
    children.push(P(t("reports.historical_comparison"), { heading: HeadingLevel.HEADING_2 }));
    s.events.slice(0, 40).forEach((e) => children.push(P(`${e.created_at.slice(0, 16).replace("T", " ")} — ${e.summary}`, { size: 18 })));
  }
  children.push(P(t("reports.limitations"), { heading: HeadingLevel.HEADING_2 }));
  s.limitations.forEach((l) => children.push(P(`• ${l}`)));
  children.push(P(t("reports.conclusion"), { heading: HeadingLevel.HEADING_2 }));
  children.push(P(scSummary(s, t)));
  children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 240 }, children: [new TextRun({ text: stripControl(s.meta.footerText || "CyberForWhat — Confidential security assessment"), size: 16, color: "64748B" })] }));
  const doc = new Document({ creator: s.meta.brandName || "CyberForWhat", title: s.meta.title, sections: [{ children }] });
  const buf = await Packer.toBuffer(doc);
  return new Uint8Array(buf);
}

// ---------------- XLSX (minimal OpenXML workbook) ----------------

function xmlEscape(v: unknown): string {
  return String(v ?? "").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "").replace(/[<>&'"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" }[c] as string));
}

function sheetXml(rows: unknown[][]): string {
  const body = rows.map((row, r) => `<row r="${r + 1}">${row.map((cell, c) => {
    const ref = `${colName(c)}${r + 1}`;
    if (typeof cell === "number" && Number.isFinite(cell)) return `<c r="${ref}"><v>${cell}</v></c>`;
    return `<c r="${ref}" t="inlineStr" s="${r === 0 ? 1 : 0}"><is><t xml:space="preserve">${xmlEscape(cell)}</t></is></c>`;
  }).join("")}</row>`).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${body}</sheetData></worksheet>`;
}

function colName(i: number): string {
  let s = "";
  let n = i + 1;
  while (n > 0) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); }
  return s;
}

export function renderXlsx(s: ReportSnapshot, t: TFunc): Uint8Array {
  const summary: unknown[][] = [
    [t("reports.type"), s.meta.title],
    [t("reports.assessment_id"), s.meta.assessmentId],
    [t("common.organization"), s.meta.orgName],
    [t("reports.generated_on"), s.meta.generatedAt],
    [t("dash.kpi.score"), s.posture.score === null ? "—" : s.posture.score],
    [t("dash.grade"), s.posture.grade],
    [t("dash.coverage"), `${s.posture.coverage.percent}%`],
    [t("dash.confidence"), s.posture.confidence],
    [t("reports.fictional"), s.meta.isDemo ? t("common.yes") : t("common.no")],
    [],
    [t("common.severity"), t("reports.key_findings")],
    ...["critical", "high", "medium", "low", "info"].map((sev) => [t(`sev.${sev}`), s.stats.bySeverity[sev] || 0]),
    [],
    [t("reports.historical_comparison"), `${s.stats.newInPeriod} new / ${s.stats.resolvedInPeriod} resolved / ${s.events.length} change events`],
  ];
  const findings: unknown[][] = [
    ["ID", t("common.severity"), t("common.category"), t("common.status"), t("common.asset"), t("common.title"), t("common.risk_score"), t("common.confidence"), t("findings.exploitability"), t("findings.first_detected"), t("findings.last_observed"), t("common.description"), t("common.evidence"), t("findings.remediation"), t("findings.risk_reason")],
    ...s.findings.map((f) => [f.id, f.severity, f.category, f.status, f.asset_label || "", f.title, f.risk_score, f.confidence, f.exploitability || "", f.first_detected, f.last_observed, f.description, f.evidence || "", f.remediation || "", f.risk_reason || ""]),
  ];
  const assets: unknown[][] = [
    [t("assets.filter_type"), "Hostname", "IP", "Port", t("common.status"), t("assets.discovery_source"), t("assets.first_seen"), t("assets.last_seen")],
    ...s.assets.map((a) => [a.asset_type, a.hostname || "", a.ip || "", a.port ?? "", a.ownership_status, a.discovery_source || "", a.first_seen, a.last_seen]),
  ];
  const tasks: unknown[][] = [
    ["ID", "Title", t("common.status"), t("findings.task_priority"), t("common.due_date"), t("findings.task_team"), t("findings.task_assignee")],
    ...s.tasks.map((tk) => [tk.id, tk.title, tk.status, tk.priority, tk.due_date || "", tk.team || "", tk.assignee || ""]),
  ];
  const sheets = [summary, findings, assets, tasks];
  const files: Record<string, Uint8Array> = {};
  files["[Content_Types].xml"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>${sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("")}<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`);
  files["_rels/.rels"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`);
  const names = ["Summary", "Findings", "Assets", "Tasks"];
  files["xl/workbook.xml"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${names.map((n, i) => `<sheet name="${n}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("")}</sheets></workbook>`);
  files["xl/_rels/workbook.xml.rels"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("")}<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`);
  files["xl/styles.xml"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF0B1220"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs></styleSheet>`);
  sheets.forEach((rows, i) => { files[`xl/worksheets/sheet${i + 1}.xml`] = strToU8(sheetXml(rows)); });
  return zipSync(files);
}

export async function renderReport(snapshot: ReportSnapshot, format: ReportFormat): Promise<{ data: Uint8Array | string; contentType: string; extension: string }> {
  const t = translator(snapshot.meta.locale);
  switch (format) {
    case "json": return { data: JSON.stringify(snapshot, null, 2), contentType: "application/json; charset=utf-8", extension: "json" };
    case "csv": return { data: renderCsv(snapshot, t), contentType: "text/csv; charset=utf-8", extension: "csv" };
    case "pdf": return { data: await renderPdf(snapshot, t), contentType: "application/pdf", extension: "pdf" };
    case "docx": return { data: await renderDocx(snapshot, t), contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", extension: "docx" };
    case "xlsx": return { data: renderXlsx(snapshot, t), contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", extension: "xlsx" };
  }
}

export function getReportSnapshot(reportId: number, orgId: number): ReportSnapshot | null {
  const row = get<{ snapshot_json: string }>("SELECT snapshot_json FROM reports WHERE id = ? AND org_id = ?", reportId, orgId);
  if (!row) return null;
  return parseJson<ReportSnapshot | null>(row.snapshot_json, null);
}
