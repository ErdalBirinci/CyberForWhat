import { all, get, run, nowIso, parseJson } from "./db";

export type PlanLimits = {
  maxDomains: number;
  maxAssets: number;
  maxMembers: number;
  maxScansPerMonth: number;
  maxVerifiedIps: number;
  maxRepos: number;
  scanModules: string[];
  monitoring: boolean;
  secretScan: boolean;
  networkScan: boolean;
  history: boolean;
  remediation: boolean;
  pdfReports: boolean;
  msp: boolean;
  whiteLabel: boolean;
  apiAccess: boolean;
  webhooks: boolean;
  ai: boolean;
};

export const DEFAULT_PLANS = [
  {
    id: "starter",
    name: "Starter",
    price_month: 0,
    price_year: 0,
    currency: "EUR",
    limits: {
      maxDomains: 1, maxAssets: 50, maxMembers: 2, maxScansPerMonth: 4, maxVerifiedIps: 0, maxRepos: 0,
      scanModules: ["discovery", "dns", "tls", "http"],
      monitoring: false, secretScan: false, networkScan: false, history: false, remediation: false,
      pdfReports: false, msp: false, whiteLabel: false, apiAccess: false, webhooks: false, ai: false,
    },
    features: ["one_verified_org", "limited_domains", "basic_discovery", "dns_assessment", "tls_assessment", "header_analysis", "basic_report"],
  },
  {
    id: "professional",
    name: "Professional",
    price_month: 249,
    price_year: 2490,
    currency: "EUR",
    limits: {
      maxDomains: 25, maxAssets: 5000, maxMembers: 25, maxScansPerMonth: 500, maxVerifiedIps: 20, maxRepos: 20,
      scanModules: ["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"],
      monitoring: true, secretScan: true, networkScan: true, history: true, remediation: true,
      pdfReports: true, msp: false, whiteLabel: false, apiAccess: false, webhooks: true, ai: true,
    },
    features: ["multiple_domains", "expanded_discovery", "network_exposure", "continuous_monitoring", "secret_exposure", "risk_prioritization", "historical_comparison", "pdf_reports", "remediation_tracking"],
  },
  {
    id: "enterprise",
    name: "Enterprise / MSP",
    price_month: 899,
    price_year: 8990,
    currency: "EUR",
    limits: {
      maxDomains: 500, maxAssets: 100000, maxMembers: 200, maxScansPerMonth: 10000, maxVerifiedIps: 500, maxRepos: 500,
      scanModules: ["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"],
      monitoring: true, secretScan: true, networkScan: true, history: true, remediation: true,
      pdfReports: true, msp: true, whiteLabel: true, apiAccess: true, webhooks: true, ai: true,
    },
    features: ["multi_customer", "workspaces", "advanced_schedules", "team_permissions", "white_label", "api_access", "webhooks", "custom_policies", "integrations", "centralized_reporting"],
  },
];

export function seedPlansAndDefaults() {
  for (const p of DEFAULT_PLANS) {
    const existing = get("SELECT id FROM plans WHERE id = ?", p.id);
    if (!existing) {
      run(
        "INSERT INTO plans (id, name, price_month, price_year, currency, limits_json, features_json, sort, active, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
        p.id, p.name, p.price_month, p.price_year, p.currency, JSON.stringify(p.limits), JSON.stringify(p.features),
        p.id === "starter" ? 1 : p.id === "professional" ? 2 : 3, nowIso()
      );
    }
  }
  // Default scan profiles
  const profiles = [
    { name: "Quick exposure check", desc: "DNS, TLS, HTTP headers and disclosure checks", modules: ["dns", "tls", "http", "disclosure"], port: null },
    { name: "Full external assessment", desc: "Discovery, DNS, TLS, HTTP, disclosure and authorized network exposure checks", modules: ["discovery", "dns", "tls", "http", "network", "disclosure"], port: "web" },
    { name: "Web surface review", desc: "TLS, HTTP headers, cookies and security.txt", modules: ["tls", "http", "disclosure"], port: null },
    { name: "Mail security review", desc: "DNS, SPF, DKIM, DMARC, DNSSEC and CAA", modules: ["dns"], port: null },
  ];
  for (const p of profiles) {
    const ex = get("SELECT id FROM scan_profiles WHERE is_system = 1 AND name = ?", p.name);
    if (!ex) {
      run("INSERT INTO scan_profiles (org_id, name, description, modules_json, port_profile, is_system, created_at) VALUES (NULL, ?, ?, ?, ?, 1, ?)", p.name, p.desc, JSON.stringify(p.modules), p.port, nowIso());
    }
  }
}

export function getPlan(planId: string) {
  const row = get<{ id: string; name: string; price_month: number; price_year: number; currency: string; limits_json: string; features_json: string; sort: number; active: number }>(
    "SELECT * FROM plans WHERE id = ?", planId
  );
  if (!row) return null;
  return { ...row, limits: parseJson<PlanLimits>(row.limits_json, DEFAULT_PLANS[0].limits as PlanLimits), features: parseJson<string[]>(row.features_json, []) };
}

export function allPlans() {
  return all<{ id: string; name: string; price_month: number; price_year: number; currency: string; limits_json: string; features_json: string; active: number }>(
    "SELECT * FROM plans ORDER BY sort ASC"
  ).map((r) => ({ ...r, limits: parseJson<PlanLimits>(r.limits_json, DEFAULT_PLANS[0].limits as PlanLimits), features: parseJson<string[]>(r.features_json, []) }));
}

export function getOrgPlan(orgId: number) {
  const sub = get<{ plan_id: string; status: string; billing_cycle: string; renews_at: string | null }>("SELECT plan_id, status, billing_cycle, renews_at FROM subscriptions WHERE org_id = ?", orgId);
  const plan = getPlan(sub?.plan_id || "starter") || getPlan("starter")!;
  return { plan, subscription: sub ?? null };
}

export function orgEntitlements(orgId: number): PlanLimits {
  return getOrgPlan(orgId).plan.limits;
}

export function setOrgPlan(orgId: number, planId: string, notes?: string) {
  run(
    `INSERT INTO subscriptions (org_id, plan_id, status, billing_cycle, started_at, renews_at, notes) VALUES (?, ?, 'active', 'month', ?, ?, ?)
     ON CONFLICT(org_id) DO UPDATE SET plan_id = excluded.plan_id, status = 'active', notes = excluded.notes`,
    orgId, planId, nowIso(), new Date(Date.now() + 30 * 86400000).toISOString(), notes || null
  );
}

export function monthStartIso(): string {
  const d = new Date();
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)).toISOString();
}
