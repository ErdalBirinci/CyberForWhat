// Role-based access control. Permissions are always enforced server-side.

export const PERMISSIONS = [
  "assets.read",
  "assets.write",
  "targets.verify",
  "scans.read",
  "scans.create",
  "scans.approve",
  "scans.execute",
  "findings.read",
  "findings.write",
  "findings.accept_risk",
  "remediation.assign",
  "reports.read",
  "reports.generate",
  "monitoring.manage",
  "users.manage",
  "billing.manage",
  "integrations.manage",
  "apikeys.manage",
  "settings.manage",
  "audit.read",
  "msp.manage",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const ROLE_LABELS: Record<string, { en: string; [k: string]: string }> = {
  platform_admin: { en: "Platform Super Administrator" },
  owner: { en: "Organization Owner" },
  security_admin: { en: "Security Administrator" },
  analyst: { en: "Security Analyst" },
  engineer: { en: "Security Engineer" },
  remediation_owner: { en: "Remediation Owner" },
  compliance_reviewer: { en: "Compliance Reviewer" },
  exec_viewer: { en: "Executive Viewer" },
  consultant: { en: "External Consultant" },
  msp_admin: { en: "MSP Administrator" },
  customer_viewer: { en: "Customer Viewer" },
};

const ALL: Permission[] = [...PERMISSIONS];

const READ_ONLY: Permission[] = ["assets.read", "scans.read", "findings.read", "reports.read"];

export const ROLE_PERMISSIONS: Record<string, Permission[]> = {
  platform_admin: ALL,
  owner: ALL,
  security_admin: [
    "assets.read", "assets.write", "targets.verify", "scans.read", "scans.create", "scans.approve", "scans.execute",
    "findings.read", "findings.write", "findings.accept_risk", "remediation.assign", "reports.read", "reports.generate",
    "monitoring.manage", "integrations.manage", "apikeys.manage", "audit.read", "users.manage",
  ],
  analyst: [
    "assets.read", "assets.write", "scans.read", "scans.create", "scans.execute", "findings.read", "findings.write",
    "reports.read", "reports.generate", "monitoring.manage",
  ],
  engineer: [
    "assets.read", "assets.write", "scans.read", "scans.create", "scans.execute", "findings.read", "findings.write",
    "reports.read", "remediation.assign",
  ],
  remediation_owner: ["assets.read", "scans.read", "findings.read", "findings.write", "reports.read"],
  compliance_reviewer: ["assets.read", "scans.read", "findings.read", "reports.read", "reports.generate", "audit.read"],
  exec_viewer: READ_ONLY,
  consultant: [
    "assets.read", "assets.write", "targets.verify", "scans.read", "scans.create", "scans.execute", "findings.read",
    "findings.write", "reports.read", "reports.generate", "monitoring.manage",
  ],
  msp_admin: [
    "assets.read", "assets.write", "targets.verify", "scans.read", "scans.create", "scans.execute", "findings.read",
    "findings.write", "reports.read", "reports.generate", "monitoring.manage", "msp.manage", "users.manage",
  ],
  customer_viewer: READ_ONLY,
};

export function hasPermission(role: string | null | undefined, perm: Permission): boolean {
  if (!role) return false;
  const perms = ROLE_PERMISSIONS[role];
  return !!perms && perms.includes(perm);
}

export function permissionsFor(role: string): Permission[] {
  return ROLE_PERMISSIONS[role] ?? [];
}

export function canManageRole(actorRole: string, targetRole: string): boolean {
  if (actorRole === "owner" || actorRole === "platform_admin") return targetRole !== "platform_admin";
  if (actorRole === "security_admin") return !["owner", "platform_admin", "security_admin"].includes(targetRole);
  return false;
}
