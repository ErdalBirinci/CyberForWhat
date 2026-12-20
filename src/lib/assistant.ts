// AI-assisted (or local rules-based) analysis. Works strictly from stored assessment observations.
import { all, get, nowIso, parseJson } from "./db";
import { computePosture } from "./scoring";
import { translator } from "@/i18n";
import { fetchWithTimeout } from "./util";

export type AiAction = "summary" | "prioritize" | "ticket" | "dns" | "changes";
export type AiResult = { text: string; source: "local_rules" | "external_ai"; findingsUsed: number; eventsUsed: number; action: AiAction };

type FRow = { id: number; title: string; severity: string; category: string; risk_score: number; status: string; asset_label: string | null; description: string; business_impact: string | null; remediation: string | null; remediation_steps_json: string; evidence: string | null; confidence: string; exploitability: string | null };

const OPEN = ["new", "open", "acknowledged", "in_progress", "reopened"];

export async function runAssistant(orgId: number, action: AiAction, locale: string, allowExternal: boolean): Promise<AiResult> {
  const t = translator(locale);
  const org = get<{ name: string; is_demo: number }>("SELECT name, is_demo FROM organizations WHERE id = ?", orgId);
  const posture = computePosture(orgId);
  const findings = all<FRow>(
    "SELECT id, title, severity, category, risk_score, status, asset_label, description, business_impact, remediation, remediation_steps_json, evidence, confidence, exploitability FROM findings WHERE org_id = ? ORDER BY risk_score DESC", orgId
  ).filter((f) => OPEN.includes(f.status) || action === "ticket" && f.status !== "false_positive");
  const events = all<{ created_at: string; event_type: string; summary: string; severity: string }>("SELECT created_at, event_type, summary, severity FROM monitoring_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 15", orgId);
  const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const open = findings.filter((f) => OPEN.includes(f.status));
  const demoNote = org?.is_demo ? "\n\n" + t("reports.fictional") : "";

  let local = "";
  let used: FRow[] = [];
  if (action === "summary") {
    used = open.slice(0, 12);
    const lines: string[] = [];
    lines.push(`Executive summary — ${org?.name} (${nowIso().slice(0, 10)})`);
    if (posture.score === null) lines.push("No completed assessment coverage exists yet. Run a verified scan before drawing conclusions.");
    else lines.push(`External Security Posture Score: ${posture.score}/100 (grade ${posture.grade}), assessment coverage ${posture.coverage.percent}%, confidence ${posture.confidence}.`);
    lines.push(`Open findings: ${open.length} (${open.filter((f) => f.severity === "critical").length} critical, ${open.filter((f) => f.severity === "high").length} high, ${open.filter((f) => f.severity === "medium").length} medium, ${open.filter((f) => f.severity === "low").length} low).`);
    for (const f of used.slice(0, 6)) lines.push(`- [${f.severity.toUpperCase()}] ${f.title} on ${f.asset_label || "unknown asset"} (risk ${f.risk_score}): ${f.business_impact || f.description}`);
    const weak = posture.breakdown.filter((b) => b.covered && b.score < 70).map((b) => `${b.label} (${b.score}/100)`);
    if (weak.length) lines.push(`Weakest assessed areas: ${weak.join(", ")}.`);
    lines.push("Recommended next steps: remediate open critical and high findings first, confirm each fix with a new scan, and keep monitoring schedules active.");
    lines.push("This score is a weighted indicator, not a certification or guarantee of security.");
    local = lines.join("\n");
  } else if (action === "prioritize") {
    used = open.slice(0, 15);
    const lines = ["Prioritization plan (ordered by risk score, then severity):"];
    if (!used.length) lines.push("- No open findings.");
    used.forEach((f, i) => {
      const steps = parseJson<string[]>(f.remediation_steps_json, []);
      lines.push(`${i + 1}. [Risk ${f.risk_score} · ${f.severity.toUpperCase()} · confidence ${f.confidence}] ${f.title} — asset: ${f.asset_label || "n/a"}. Fix: ${f.remediation || "see finding guidance"}${steps[0] ? ` First step: ${steps[0]}` : ""}`);
    });
    lines.push("Rationale: risk score = base severity × confidence × business criticality × exposure × exploitability. Re-scan after each fix to confirm resolution.");
    local = lines.join("\n");
  } else if (action === "ticket") {
    used = open.slice(0, 1);
    const f = used[0];
    if (!f) local = "No open finding is available for a ticket draft.";
    else {
      const steps = parseJson<string[]>(f.remediation_steps_json, []);
      local = [
        `Title: Remediate ${f.title} on ${f.asset_label || "affected asset"}`,
        "",
        "Summary:",
        `${f.description}`,
        "",
        `Affected asset: ${f.asset_label || "n/a"}`,
        `Severity: ${f.severity} · Confidence: ${f.confidence} · Risk score: ${f.risk_score} · Exploitability: ${f.exploitability || "unknown"}`,
        "",
        "Business impact:",
        f.business_impact || "See finding description.",
        "",
        "Evidence (masked where sensitive):",
        f.evidence ? f.evidence.slice(0, 600) : "Stored with the finding in CyberForWhat.",
        "",
        "Remediation steps:",
        ...(steps.length ? steps.map((s, i) => `${i + 1}. ${s}`) : [f.remediation || "Follow the finding guidance."]),
        "",
        "Verification:",
        "After the change is deployed, run a new CyberForWhat scan of the asset and confirm the finding is no longer observed. Record the verification on the finding.",
        "",
        `Draft reference: CyberForWhat finding #${f.id} (assessment data at ${nowIso().slice(0, 10)}).`,
      ].join("\n");
    }
  } else if (action === "dns") {
    used = open.filter((f) => ["dns_misconfiguration", "email_authentication"].includes(f.category));
    const lines = ["DNS and email authentication findings explained:"];
    if (!used.length) lines.push("- No open DNS or email authentication findings.");
    for (const f of used) lines.push(`- ${f.title} (${f.severity}): ${f.description} Why it matters: ${f.business_impact || "see description"} How to fix: ${f.remediation || "see finding guidance"}`);
    lines.push("Technical terms such as SPF, DKIM, DMARC, DNSSEC and CAA are kept in their standard form because they identify specific DNS mechanisms.");
    local = lines.join("\n");
  } else {
    used = [];
    const lines = ["Attack surface changes (most recent detected changes):"];
    if (!events.length) lines.push("- No change events have been recorded yet. Change detection starts after the first completed scan with a stored baseline.");
    for (const e of events) lines.push(`- ${e.created_at.slice(0, 16).replace("T", " ")} UTC [${e.severity}] ${e.summary}`);
    lines.push("Change detection compares each completed scan with the previous stored state. A temporary scan failure does not mark an asset as removed.");
    local = lines.join("\n");
  }
  local = (local + demoNote).trim();

  // Optional external provider. Only a redacted summary is sent (no raw evidence, no secrets).
  if (allowExternal && process.env.OPENAI_API_KEY) {
    try {
      const payload = {
        organization: org?.name, posture: { score: posture.score, grade: posture.grade, coverage: posture.coverage.percent },
        openFindings: used.map((f) => ({ title: f.title, severity: f.severity, category: f.category, riskScore: f.risk_score, asset: f.asset_label, description: f.description, remediation: f.remediation })),
        recentChanges: events.map((e) => ({ at: e.created_at, summary: e.summary, severity: e.severity })),
      };
      const res = await fetchWithTimeout("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${process.env.OPENAI_API_KEY}` },
        body: JSON.stringify({
          model: process.env.OPENAI_MODEL || "gpt-4o-mini",
          temperature: 0.2,
          max_tokens: 900,
          messages: [
            { role: "system", content: "You are a cybersecurity analyst assistant. Use ONLY the JSON observations provided. Never invent scan results, vulnerabilities, CVSS scores or exploitability claims. Do not claim anything was exploited or is confirmed exploitable without evidence. Write in the language code: " + locale + ". Distinguish observations from recommendations." },
            { role: "user", content: `Task: ${action}. Observations: ${JSON.stringify(payload)}` },
          ],
        }),
        timeoutMs: 25000,
      });
      if (res.ok) {
        const j = (await res.json()) as { choices?: { message?: { content?: string } }[] };
        const text = j.choices?.[0]?.message?.content?.trim();
        if (text) return { text: text + (org?.is_demo ? `\n\n${t("common.demo_banner")}` : ""), source: "external_ai", findingsUsed: used.length, eventsUsed: events.length, action };
      }
    } catch {
      // fall back to local analysis below
    }
  }
  return { text: local, source: "local_rules", findingsUsed: used.length, eventsUsed: events.length, action };
}
