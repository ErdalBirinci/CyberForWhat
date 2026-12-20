// RFC 9116 security.txt parser and disclosure-readiness assessment (pure logic).
import type { CheckResult, FindingDraft } from "../scan-types";

export type SecurityTxtFields = {
  contact: string[];
  expires: string | null;
  encryption: string[];
  acknowledgments: string[];
  preferredLanguages: string[];
  canonical: string[];
  policy: string[];
  hiring: string[];
  other: Record<string, string[]>;
};

export type SecurityTxtAnalysis = {
  found: boolean;
  url?: string;
  status?: number;
  fields?: SecurityTxtFields;
  errors: string[];
  warnings: string[];
  expiresDays: number | null;
  readinessScore: number;
};

const FIELD_MAP: Record<string, keyof SecurityTxtFields> = {
  contact: "contact",
  expires: "expires",
  encryption: "encryption",
  acknowledgments: "acknowledgments",
  "preferred-languages": "preferredLanguages",
  canonical: "canonical",
  policy: "policy",
  hiring: "hiring",
};

export function parseSecurityTxt(body: string): { fields: SecurityTxtFields; errors: string[] } {
  const fields: SecurityTxtFields = { contact: [], expires: null, encryption: [], acknowledgments: [], preferredLanguages: [], canonical: [], policy: [], hiring: [], other: {} };
  const errors: string[] = [];
  const lines = body.split(/\r?\n/);
  let mediaTypeLine = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#")) {
      if (/^#\s*Language:/i.test(line)) mediaTypeLine = true;
      continue;
    }
    const idx = line.indexOf(":");
    if (idx <= 0) {
      errors.push(`Invalid line (no field name): ${line.slice(0, 40)}`);
      continue;
    }
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === "expires") {
      if (fields.expires) errors.push("Duplicate Expires field.");
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(val) || Number.isNaN(Date.parse(val))) {
        errors.push(`Expires is not a valid ISO 8601 timestamp: ${val}`);
      } else fields.expires = val;
      continue;
    }
    const mapped = FIELD_MAP[key];
    if (mapped && mapped !== "expires") {
      (fields[mapped] as string[]).push(val);
    } else if (key === "acknowledgments") {
      fields.acknowledgments.push(val);
    } else if (key === "preferred-languages") {
      fields.preferredLanguages.push(val);
    } else if (key === "canonical") {
      fields.canonical.push(val);
    } else {
      (fields.other[key] ||= []).push(val);
    }
  }
  void mediaTypeLine;
  if (!fields.contact.length) errors.push("Required Contact field is missing.");
  if (!fields.expires) errors.push("Required Expires field is missing.");
  for (const c of fields.contact) {
    if (!/^(https?:\/\/|mailto:|tel:)/i.test(c)) errors.push(`Contact value is not a valid URI: ${c.slice(0, 60)}`);
  }
  return { fields, errors };
}

export function analyzeSecurityTxt(input: { found: boolean; body?: string; url?: string; status?: number; now?: Date }): SecurityTxtAnalysis {
  const now = input.now ?? new Date();
  if (!input.found) {
    return { found: false, errors: [], warnings: ["No security.txt file is published."], expiresDays: null, readinessScore: 0 };
  }
  const { fields, errors } = parseSecurityTxt(input.body || "");
  const warnings: string[] = [];
  let expiresDays: number | null = null;
  if (fields.expires) {
    expiresDays = Math.floor((Date.parse(fields.expires) - now.getTime()) / 86400000);
    if (expiresDays < 0) warnings.push(`The security.txt file expired ${Math.abs(expiresDays)} day(s) ago.`);
  }
  if (!fields.policy.length) warnings.push("No Policy field: researchers have no documented disclosure policy to follow.");
  if (!fields.encryption.length) warnings.push("No Encryption field: researchers cannot encrypt sensitive reports.");
  if (!fields.preferredLanguages.length) warnings.push("No Preferred-Languages field.");
  if (!fields.canonical.length) warnings.push("No Canonical field.");
  let score = 0;
  if (fields.contact.length && fields.contact.every((c) => /^(https?:\/\/|mailto:|tel:)/i.test(c))) score += 30;
  if (fields.expires && expiresDays !== null && expiresDays >= 0) score += 20;
  if (fields.policy.length) score += 15;
  if (fields.encryption.length) score += 10;
  if (fields.preferredLanguages.length) score += 5;
  if (fields.canonical.length) score += 5;
  if (!errors.length) score += 5;
  if (fields.acknowledgments.length) score += 5;
  if (fields.hiring.length) score += 5;
  return { found: true, url: input.url, status: input.status, fields, errors, warnings, expiresDays, readinessScore: Math.min(100, score) };
}

export function securityTxtToCheck(host: string, a: SecurityTxtAnalysis): CheckResult {
  const check = `security_txt:${host}`;
  const findings: FindingDraft[] = [];
  if (!a.found) {
    findings.push({
      module: "disclosure", code: "securitytxt_missing", category: "vulnerability_disclosure", title: "No security.txt vulnerability disclosure file", severity: "info", confidence: "high",
      description: "Neither /.well-known/security.txt nor /security.txt is published. Security researchers have no standard contact channel for reporting vulnerabilities.",
      businessImpact: "Reports of vulnerabilities may go to wrong addresses or be publicly disclosed instead of privately. This is a maturity gap, not a confirmed vulnerability.",
      technicalImpact: "No RFC 9116 security.txt file.", exploitability: "unknown",
      evidence: `Checked https://${host}/.well-known/security.txt and https://${host}/security.txt`,
      remediation: "Publish /.well-known/security.txt with Contact, Expires, Policy and Preferred-Languages fields per RFC 9116.",
      remediationSteps: ["Create /.well-known/security.txt.", "Add Contact: mailto:security@yourdomain and an Expires date less than one year ahead.", "Add Policy and Encryption links.", "Review the Expires date at least every six months."],
      references: ["RFC 9116"],
    });
  } else {
    const f = a.fields!;
    if (!f.contact.length || a.errors.some((e) => e.includes("Contact"))) {
      findings.push({
        module: "disclosure", code: "securitytxt_contact_missing", category: "vulnerability_disclosure", title: "security.txt has no valid Contact field", severity: "medium", confidence: "high",
        description: "The security.txt file does not contain a usable Contact field, so researchers cannot report findings.",
        businessImpact: "Vulnerability reports may not reach the security team.", technicalImpact: "RFC 9116 required field missing.", exploitability: "unknown",
        evidence: `File: ${a.url || host} | errors: ${a.errors.join("; ")}`,
        remediation: "Add at least one Contact field (mailto: or https: URL) to security.txt.", remediationSteps: ["Add Contact: mailto:security@yourdomain."], references: ["RFC 9116 §2.5.1"],
      });
    }
    if (f.expires && a.expiresDays !== null && a.expiresDays < 0) {
      findings.push({
        module: "disclosure", code: "securitytxt_expired", category: "vulnerability_disclosure", title: "security.txt has expired", severity: "low", confidence: "high",
        description: `The Expires field (${f.expires}) is ${Math.abs(a.expiresDays)} day(s) in the past. Researchers should not trust an expired file.`,
        businessImpact: "The disclosure channel may be considered inactive.", technicalImpact: "Expired RFC 9116 Expires field.", exploitability: "unknown",
        evidence: `Expires: ${f.expires}`, remediation: "Update the Expires field (recommended: less than one year in the future).", remediationSteps: ["Set a new Expires timestamp."], references: ["RFC 9116 §2.5.5"],
      });
    }
    if (a.errors.filter((e) => !e.includes("Contact") && !e.includes("Expires")).length) {
      findings.push({
        module: "disclosure", code: "securitytxt_invalid", category: "vulnerability_disclosure", title: "security.txt has format problems", severity: "low", confidence: "high",
        description: `Format issues: ${a.errors.join("; ")}`,
        businessImpact: "Parsers may ignore parts of the file.", technicalImpact: "Invalid RFC 9116 fields.", exploitability: "unknown",
        evidence: `Errors: ${a.errors.join("; ")}`, remediation: "Correct the listed fields according to RFC 9116.", remediationSteps: a.errors.map((e) => `Fix: ${e}`), references: ["RFC 9116"],
      });
    } else if (a.fields && !a.fields.policy.length) {
      findings.push({
        module: "disclosure", code: "securitytxt_no_policy", category: "vulnerability_disclosure", title: "security.txt has no disclosure Policy link", severity: "info", confidence: "high",
        description: "The file does not link a vulnerability disclosure policy. Researchers cannot see the rules of engagement.",
        businessImpact: "Slower, less predictable vulnerability reports.", technicalImpact: "No Policy field.", exploitability: "unknown",
        evidence: `File: ${a.url || host}`, remediation: "Publish a vulnerability disclosure policy page and reference it with Policy: https://...",
        remediationSteps: ["Create a VDP page.", "Add Policy: URL to security.txt."], references: ["RFC 9116 §2.5.2"],
      });
    }
  }
  return {
    module: "disclosure", check,
    status: findings.some((x) => x.severity !== "info") ? "finding" : findings.length ? "info" : "ok",
    summary: a.found ? `security.txt found (readiness score ${a.readinessScore}/100). ${a.warnings.join(" ")}`.trim() : "No security.txt file found.",
    findings: findings.length ? findings : undefined,
    details: { analysis: a },
  };
}
