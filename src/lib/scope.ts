// Scope and authorization validation used by the scan engine at execution time.
import dns from "node:dns/promises";
import { all, get } from "./db";
import { ipInCidr, isLocalHostname, isPrivateOrReservedIp, normalizeDomain } from "./util";

export type ScopeResult = { ok: boolean; reason?: string; domainRecordId?: number };

export function verifiedDomainForHost(orgId: number, host: string): { id: number; domain: string } | null {
  const h = normalizeDomain(host);
  const rows = all<{ id: number; domain: string; status: string; expires_at: string | null }>(
    "SELECT id, domain, status, expires_at FROM verified_domains WHERE org_id = ? AND status = 'verified'", orgId
  );
  let best: { id: number; domain: string } | null = null;
  for (const r of rows) {
    if (r.expires_at && Date.parse(r.expires_at) < Date.now()) continue;
    if (h === r.domain || h.endsWith("." + r.domain)) {
      if (!best || r.domain.length > best.domain.length) best = { id: r.id, domain: r.domain };
    }
  }
  return best;
}

export function authorizedCidrs(orgId: number): { id: number; cidr: string; label: string | null }[] {
  const rows = all<{ id: number; cidr: string; label: string | null; expires_at: string | null }>(
    "SELECT id, cidr, label, expires_at FROM authorized_ip_ranges WHERE org_id = ? AND status = 'verified'", orgId
  );
  return rows.filter((r) => !r.expires_at || Date.parse(r.expires_at) > Date.now()).map(({ id, cidr, label }) => ({ id, cidr, label }));
}

export function ipAuthorized(orgId: number, ip: string): boolean {
  if (isPrivateOrReservedIp(ip)) return false;
  if (!authorizedCidrs(orgId).some((c) => ipInCidr(ip, c.cidr))) return false;
  // The IP must also be tied to an explicitly verified in-scope asset of this org.
  const asset = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND ip = ? AND ownership_status = 'verified' AND scope_status = 'in_scope' LIMIT 1", orgId, ip);
  return !!asset;
}

/** Validate that a hostname may be actively assessed for remote checks (TLS, HTTP, disclosure). */
export function canActivelyScanHost(orgId: number, host: string): ScopeResult {
  const h = normalizeDomain(host);
  if (!h || h.length > 253) return { ok: false, reason: "Invalid hostname." };
  if (isLocalHostname(h) || isPrivateOrReservedIp(h)) return { ok: false, reason: "Target resolves to a disallowed address." };
  if (!h.includes(".")) return { ok: false, reason: "Invalid hostname." };
  const dom = verifiedDomainForHost(orgId, h);
  if (!dom) return { ok: false, reason: "Domain ownership is not verified or verification has expired." };
  // The specific hostname must be an explicitly verified in-scope asset.
  const asset = get<{ id: number; ownership_status: string; scope_status: string }>(
    "SELECT id, ownership_status, scope_status FROM assets WHERE org_id = ? AND hostname = ? AND asset_type IN ('domain','subdomain')", orgId, h
  );
  if (!asset) return { ok: false, reason: "Host is not in the registered asset inventory." };
  if (asset.ownership_status !== "verified") return { ok: false, reason: "Host is not verified." };
  if (asset.scope_status !== "in_scope") return { ok: false, reason: "Host is out of scope." };
  return { ok: true, domainRecordId: dom.id };
}

/** Resolve a hostname and ensure every resolved address is public. Protects against DNS rebinding to internal ranges. */
export async function resolvePublicIps(host: string): Promise<{ ips: string[]; blocked: string[] }> {
  const ips = new Set<string>();
  const blocked: string[] = [];
  try {
    const r4 = await dns.resolve4(host);
    r4.forEach((ip) => ips.add(ip));
  } catch { /* no A records */ }
  try {
    const r6 = await dns.resolve6(host);
    r6.forEach((ip) => ips.add(ip));
  } catch { /* no AAAA records */ }
  const out: string[] = [];
  for (const ip of ips) {
    if (isPrivateOrReservedIp(ip)) blocked.push(ip);
    else out.push(ip);
  }
  return { ips: out, blocked };
}

/**
 * Guard for outbound HTTP requests during scanning: URL must be https/http, hostname must be in
 * verified scope, and all resolved IPs must be public. Redirects are never followed automatically.
 */
export async function safeFetchInScope(orgId: number, url: string, opts: { allowHttp?: boolean } = {}): Promise<{ ok: boolean; reason?: string; ip?: string }> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return { ok: false, reason: "Invalid URL." };
  }
  if (u.protocol !== "https:" && !(opts.allowHttp && u.protocol === "http:")) return { ok: false, reason: "Only HTTPS URLs are allowed." };
  if (u.username || u.password) return { ok: false, reason: "Credentials in URLs are not allowed." };
  const host = normalizeDomain(u.hostname);
  const scope = canActivelyScanHost(orgId, host);
  if (!scope.ok) return scope;
  const resolved = await resolvePublicIps(host);
  if (resolved.blocked.length) return { ok: false, reason: "Hostname resolves to a private or reserved address." };
  if (!resolved.ips.length) return { ok: false, reason: "Hostname does not resolve." };
  return { ok: true, ip: resolved.ips[0] };
}
