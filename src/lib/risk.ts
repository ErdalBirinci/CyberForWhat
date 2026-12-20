import { clamp, severityRank } from "./util";
import type { Confidence, Severity } from "./scan-types";

export const SEVERITY_BASE: Record<Severity, number> = { info: 5, low: 25, medium: 50, high: 75, critical: 95 };
export const CONFIDENCE_FACTOR: Record<Confidence, number> = { high: 1.0, medium: 0.9, low: 0.75 };
export const CRITICALITY_FACTOR: Record<string, number> = { critical: 1.2, high: 1.1, medium: 1.0, low: 0.9 };
export const EXPOSURE_FACTOR: Record<string, number> = { internet: 1.1, restricted: 0.95, internal: 0.8 };
export const EXPLOITABILITY_FACTOR: Record<string, number> = { easy: 1.1, moderate: 1.0, difficult: 0.95, unknown: 1.0 };

export type RiskInput = {
  severity: Severity;
  confidence: Confidence;
  businessCriticality?: string;
  exposure?: string;
  exploitability?: string;
};

export type RiskOutput = { score: number; band: string; reason: string };

export function computeFindingRisk(input: RiskInput): RiskOutput {
  const base = SEVERITY_BASE[input.severity] ?? 5;
  const conf = CONFIDENCE_FACTOR[input.confidence] ?? 0.9;
  const critKey = input.businessCriticality || "medium";
  const crit = CRITICALITY_FACTOR[critKey] ?? 1.0;
  const expKey = input.exposure || "internet";
  const exp = EXPOSURE_FACTOR[expKey] ?? 1.0;
  const exKey = input.exploitability || "unknown";
  const ex = EXPLOITABILITY_FACTOR[exKey] ?? 1.0;
  const score = clamp(Math.round(base * conf * crit * exp * ex * 10) / 10, 0, 100);
  const reason =
    `Base ${base} (${labelSeverity(input.severity)}) × confidence ${conf.toFixed(2)} (${input.confidence}) × ` +
    `business criticality ${crit.toFixed(2)} (${critKey}) × exposure ${exp.toFixed(2)} (${expKey}) × ` +
    `exploitability ${ex.toFixed(2)} (${exKey}) = ${score}`;
  return { score, band: riskBand(score), reason };
}

export function labelSeverity(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function riskBand(score: number): string {
  if (score >= 90) return "critical";
  if (score >= 70) return "high";
  if (score >= 40) return "medium";
  if (score >= 15) return "low";
  return "info";
}

export function maxSeverity(list: string[]): Severity {
  let best: Severity = "info";
  for (const s of list) if (severityRank(s) > severityRank(best)) best = s as Severity;
  return best;
}
