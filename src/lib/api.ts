import { NextResponse, type NextRequest } from "next/server";
import { get, run, nowIso } from "./db";
import { getSessionUser, SESSION_COOKIE, sha256 } from "./security";
import { hasPermission, type Permission } from "./rbac";
import { audit } from "./audit";

export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(status: number, message: string, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function json(data: unknown, status = 200) {
  return NextResponse.json(data, { status, headers: { "Cache-Control": "no-store" } });
}

export function clientIp(req: Request): string {
  const h = req.headers;
  return (h.get("x-forwarded-for") || "").split(",")[0].trim() || h.get("x-real-ip") || "local";
}

export function assertSameOrigin(req: Request) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return;
  const origin = req.headers.get("origin");
  const site = req.headers.get("sec-fetch-site");
  if (site === "cross-site") throw new ApiError(403, "Cross-site request blocked.", "csrf");
  if (origin) {
    let host = "";
    try {
      host = new URL(origin).host;
    } catch {
      throw new ApiError(403, "Invalid origin.", "csrf");
    }
    const allowed = [req.headers.get("host"), req.headers.get("x-forwarded-host")].filter(Boolean);
    if (!allowed.includes(host)) throw new ApiError(403, "Origin not allowed.", "csrf");
  }
}

export function rateLimit(key: string, limit: number, windowSec: number) {
  const now = Math.floor(Date.now() / 1000);
  const row = get<{ window_start: number; count: number }>("SELECT window_start, count FROM rate_limits WHERE key = ?", key);
  if (!row || now - row.window_start >= windowSec) {
    run("INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1) ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1", key, now);
    return;
  }
  if (row.count >= limit) throw new ApiError(429, "Too many requests. Try again later.", "rate_limited");
  run("UPDATE rate_limits SET count = count + 1 WHERE key = ?", key);
}

export type AuthUser = { id: number; email: string; name: string; locale: string; is_platform_admin: number; email_verified_at: string | null; mfa_enabled: number };
export type AuthContext = { user: AuthUser | null; via: "session" | "api_key"; orgId: number | null; ip: string };

export async function getAuth(req: Request): Promise<AuthContext> {
  const ip = clientIp(req);
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer cfw_")) {
    const raw = auth.slice(7).trim();
    const key = get<{ id: number; org_id: number; scopes_json: string; revoked_at: string | null; key_prefix: string }>(
      "SELECT id, org_id, scopes_json, revoked_at, key_prefix FROM api_keys WHERE key_hash = ?",
      sha256(raw)
    );
    if (!key || key.revoked_at) throw new ApiError(401, "Invalid API key.", "invalid_api_key");
    const u = `cfw_api_${key.id}`;
    run("UPDATE api_keys SET last_used_at = ? WHERE id = ?", nowIso(), key.id);
    run("INSERT OR IGNORE INTO users (email, password_hash, name, created_at) VALUES (?, '!', ?, ?)", `${u}@api.local`, `API key ${key.key_prefix}`, nowIso());
    const apiUser = get<AuthUser>("SELECT id, email, name, locale, is_platform_admin, email_verified_at, mfa_enabled FROM users WHERE email = ?", `${u}@api.local`)!;
    return { user: apiUser, via: "api_key", orgId: key.org_id, ip };
  }
  let token: string | undefined;
  const cookieHeader = req.headers.get("cookie");
  if (cookieHeader) {
    for (const part of cookieHeader.split(";")) {
      const [k, ...v] = part.trim().split("=");
      if (k === SESSION_COOKIE) token = decodeURIComponent(v.join("="));
    }
  }
  const u = getSessionUser(token);
  if (!u) return { user: null, via: "session", orgId: null, ip };
  return { user: { id: u.id, email: u.email, name: u.name, locale: u.locale, is_platform_admin: u.is_platform_admin, email_verified_at: u.email_verified_at, mfa_enabled: u.mfa_enabled }, via: "session", orgId: null, ip };
}

export async function requireUser(req: Request): Promise<AuthContext & { user: AuthUser }> {
  assertSameOrigin(req);
  const ctx = await getAuth(req);
  if (!ctx.user) throw new ApiError(401, "Authentication required.", "unauthenticated");
  if (ctx.via !== "session") throw new ApiError(403, "This endpoint requires a user session.", "forbidden");
  return ctx as AuthContext & { user: AuthUser };
}

const READ_PERMS: Permission[] = ["assets.read", "scans.read", "findings.read", "reports.read"];

export type OrgContext = {
  user: AuthUser | null;
  via: "session" | "api_key";
  orgId: number;
  role: string;
  membershipId: number | null;
  viaMsp: boolean;
  mspOrgId: number | null;
  ip: string;
  isPlatformAdmin: boolean;
  can: (perm: Permission) => boolean;
};

export async function requireOrg(req: Request, orgId: number, perm?: Permission): Promise<OrgContext> {
  assertSameOrigin(req);
  const ctx = await getAuth(req);
  if (!ctx.user) throw new ApiError(401, "Authentication required.", "unauthenticated");
  const org = get<{ id: number; suspended_at: string | null }>("SELECT id, suspended_at FROM organizations WHERE id = ?", orgId);
  if (!org) throw new ApiError(404, "Organization not found.", "not_found");

  if (ctx.via === "api_key") {
    if (ctx.orgId !== orgId) throw new ApiError(403, "API key is not valid for this organization.", "forbidden");
    if (perm && !READ_PERMS.includes(perm)) throw new ApiError(403, "API keys have read-only access.", "forbidden");
    return { user: ctx.user, via: "api_key", orgId, role: "api", membershipId: null, viaMsp: false, mspOrgId: null, ip: ctx.ip, isPlatformAdmin: false, can: (p) => !!p && READ_PERMS.includes(p) };
  }

  const membership = get<{ id: number; role: string; status: string }>(
    "SELECT id, role, status FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active'",
    orgId, ctx.user.id
  );
  if (membership) {
    if (org.suspended_at && !ctx.user.is_platform_admin) throw new ApiError(403, "Organization is suspended.", "suspended");
    if (perm && !hasPermission(membership.role, perm)) throw new ApiError(403, "You do not have permission for this action.", "forbidden");
    return { user: ctx.user, via: "session", orgId, role: membership.role, membershipId: membership.id, viaMsp: false, mspOrgId: null, ip: ctx.ip, isPlatformAdmin: !!ctx.user.is_platform_admin, can: (p) => hasPermission(membership.role, p) };
  }

  // MSP access: active relationship + user is msp_admin/owner in the MSP organization.
  const msp = get<{ id: number; msp_org_id: number; status: string }>(
    `SELECT m.id, m.msp_org_id, m.status FROM msp_relationships m
     JOIN organization_memberships om ON om.org_id = m.msp_org_id AND om.user_id = ? AND om.status = 'active'
     WHERE m.customer_org_id = ? AND m.status = 'active' AND om.role IN ('msp_admin', 'owner')`,
    ctx.user.id, orgId
  );
  if (msp) {
    if (org.suspended_at) throw new ApiError(403, "Organization is suspended.", "suspended");
    if (perm && !hasPermission("msp_admin", perm)) throw new ApiError(403, "You do not have permission for this action.", "forbidden");
    audit(orgId, ctx.user.id, "msp.access", "organization", orgId, { msp_org_id: msp.msp_org_id, perm }, ctx.ip);
    return { user: ctx.user, via: "session", orgId, role: "msp_admin", membershipId: null, viaMsp: true, mspOrgId: msp.msp_org_id, ip: ctx.ip, isPlatformAdmin: !!ctx.user.is_platform_admin, can: (p) => hasPermission("msp_admin", p) };
  }

  if (ctx.user.is_platform_admin) {
    if (perm && !hasPermission("platform_admin", perm)) throw new ApiError(403, "You do not have permission for this action.", "forbidden");
    audit(orgId, ctx.user.id, "admin.data_access", "organization", orgId, { perm, reason: req.headers.get("x-cfw-support-reason") || "platform administration" }, ctx.ip);
    return { user: ctx.user, via: "session", orgId, role: "platform_admin", membershipId: null, viaMsp: false, mspOrgId: null, ip: ctx.ip, isPlatformAdmin: true, can: (p) => hasPermission("platform_admin", p) };
  }

  throw new ApiError(403, "You are not a member of this organization.", "forbidden");
}

export async function requirePlatformAdmin(req: Request) {
  const ctx = await requireUser(req);
  if (!ctx.user.is_platform_admin) throw new ApiError(403, "Platform administrator access required.", "forbidden");
  return ctx;
}

export function handleError(e: unknown) {
  if (e instanceof ApiError) return json({ error: e.message, code: e.code }, e.status);
  console.error("[api] unhandled error", e);
  return json({ error: "Internal server error." }, 500);
}

export async function withApi<T>(fn: () => Promise<T>): Promise<NextResponse> {
  try {
    const result = await fn();
    if (result instanceof NextResponse) return result;
    return json(result);
  } catch (e) {
    return handleError(e);
  }
}

export function orgIdParam(req: NextRequest): number {
  const id = Number(req.nextUrl.searchParams.get("orgId"));
  if (!Number.isInteger(id) || id <= 0) throw new ApiError(400, "orgId is required.");
  return id;
}
