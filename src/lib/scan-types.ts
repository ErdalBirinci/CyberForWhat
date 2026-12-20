export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Confidence = "low" | "medium" | "high";
export type CheckStatus = "ok" | "finding" | "info" | "skipped" | "error" | "unavailable";

export const FINDING_CATEGORIES = [
  "attack_surface",
  "dns_misconfiguration",
  "email_authentication",
  "tls_weakness",
  "certificate_expiration",
  "http_security",
  "network_exposure",
  "secret_exposure",
  "vulnerability_disclosure",
  "ownership_uncertainty",
  "configuration_drift",
] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];

export type FindingDraft = {
  module?: string;
  code: string;
  category: FindingCategory;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  businessImpact?: string;
  technicalImpact?: string;
  exploitability?: "easy" | "moderate" | "difficult" | "unknown";
  evidence?: string;
  remediation?: string;
  remediationSteps?: string[];
  references?: string[];
  assetLabel?: string;
  details?: Record<string, unknown>;
};

export type CheckResult = {
  module: string;
  check: string;
  status: CheckStatus;
  summary: string;
  details?: Record<string, unknown>;
  findings?: FindingDraft[];
};

export function finding(module: string, check: string, draft: FindingDraft, summary?: string, details?: Record<string, unknown>): CheckResult {
  return { module, check, status: "finding", summary: summary || draft.title, details: details || {}, findings: [draft] };
}

export function ok(module: string, check: string, summary: string, details: Record<string, unknown> = {}): CheckResult {
  return { module, check, status: "ok", summary, details };
}

export function info(module: string, check: string, summary: string, details: Record<string, unknown> = {}, findings?: FindingDraft[]): CheckResult {
  return { module, check, status: "info", summary, details, findings };
}

export function skipped(module: string, check: string, summary: string, details: Record<string, unknown> = {}): CheckResult {
  return { module, check, status: "skipped", summary, details };
}

export function errored(module: string, check: string, summary: string, details: Record<string, unknown> = {}): CheckResult {
  return { module, check, status: "error", summary, details };
}

export function unavailable(module: string, check: string, summary: string, details: Record<string, unknown> = {}): CheckResult {
  return { module, check, status: "unavailable", summary, details };
}
