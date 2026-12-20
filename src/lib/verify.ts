// Domain ownership and IP range authorization verification.
import dns from "node:dns/promises";
import { all, get, run, nowIso } from "./db";
import { isValidDomain, isPrivateOrReservedIp, normalizeDomain, ipInCidr, ipv4ToInt } from "./util";
import { resolvePublicIps } from "./scope";
import { pinnedRequest } from "./scanners/http";
import { audit } from "./audit";

export const VERIFICATION_TTL_DAYS = 180;
export const IP_RANGE_TTL_DAYS = 90;

export type DomainRow = { id: number; org_id: number; domain: string; status: string; method: string; token: string; verified_at: string | null; expires_at: string | null; is_demo: number };

export function verificationRecordName(domain: string): string {
  return `_cfw-verify.${domain}`;
}

export function verificationRecordValue(record: DomainRow): string {
  if (record.method === "dns_cname") return `${record.token}.verify.cyberforwhat.example`;
  return `cfw-verify=${record.token}`;
}

export async function checkDomainChallenge(record: DomainRow): Promise<{ ok: boolean; message: string }> {
  const domain = normalizeDomain(record.domain);
  try {
    if (record.method === "dns_txt") {
      const rows = await dns.resolveTxt(verificationRecordName(domain));
      const flat = rows.map((r) => r.join(""));
      const found = flat.some((v) => v.trim() === `cfw-verify=${record.token}` || v.includes(`cfw-verify=${record.token}`));
      return found ? { ok: true, message: "TXT record matched." } : { ok: false, message: `TXT record found at ${verificationRecordName(domain)} but it does not contain the expected token.` };
    }
    if (record.method === "dns_cname") {
      const targets = await dns.resolveCname(verificationRecordName(domain));
      const expected = `${record.token}.verify.cyberforwhat.example`;
      const found = targets.some((t) => t.toLowerCase().replace(/\.$/, "") === expected || t.toLowerCase().includes(record.token));
      return found ? { ok: true, message: "CNAME record matched." } : { ok: false, message: `CNAME at ${verificationRecordName(domain)} points to ${targets.join(", ")}, not to the expected target.` };
    }
    if (record.method === "http") {
      const resolved = await resolvePublicIps(domain);
      if (resolved.blocked.length) return { ok: false, message: "Domain resolves to a private or reserved address. Verification over HTTP is not permitted." };
      if (!resolved.ips.length) return { ok: false, message: "Domain does not resolve to a public IP address yet." };
      const ip = resolved.ips[0];
      const res = await pinnedRequest("https:", ip, domain, 443, "/.well-known/cfw-verify.txt", 8000);
      if (res.status !== 200) return { ok: false, message: `https://${domain}/.well-known/cfw-verify.txt returned HTTP ${res.status}.` };
      return res.bodySnippet.includes(`cfw-verify=${record.token}`) ? { ok: true, message: "HTTP challenge matched." } : { ok: false, message: "Challenge file found but the token does not match." };
    }
    return { ok: false, message: "Unsupported verification method." };
  } catch (e: unknown) {
    const code = (e as { code?: string })?.code || "ERR";
    if (code === "ENOTFOUND" || code === "ENODATA") return { ok: false, message: `No verification record found (${code}). Publish the record and wait for DNS propagation.` };
    return { ok: false, message: `Verification lookup failed (${code}). Try again shortly.` };
  }
}

export async function verifyDomain(orgId: number, domainId: number, userId: number, ip: string | null): Promise<{ ok: boolean; message: string }> {
  const record = get<DomainRow>("SELECT * FROM verified_domains WHERE id = ? AND org_id = ?", domainId, orgId);
  if (!record) return { ok: false, message: "Domain record not found." };
  if (record.is_demo) return { ok: false, message: "Demo domains are fictional and cannot be verified." };
  const res = await checkDomainChallenge(record);
  const now = nowIso();
  run("UPDATE verified_domains SET last_check_at = ?, last_check_result = ? WHERE id = ?", now, res.message, domainId);
  if (!res.ok) {
    audit(orgId, userId, "domain.verify_failed", "verified_domain", domainId, { domain: record.domain, message: res.message }, ip);
    return res;
  }
  const expires = new Date(Date.now() + VERIFICATION_TTL_DAYS * 86400000).toISOString();
  run("UPDATE verified_domains SET status = 'verified', verified_at = COALESCE(verified_at, ?), expires_at = ? WHERE id = ?", now, expires, domainId);
  // Root domain asset becomes verified
  const existing = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'domain' AND hostname = ?", orgId, record.domain);
  if (existing) {
    run("UPDATE assets SET ownership_status = 'verified', scope_status = 'in_scope', removed_at = NULL, updated_at = ? WHERE id = ?", now, existing.id);
  } else {
    const r = run(
      "INSERT INTO assets (org_id, asset_type, hostname, parent_domain, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, created_at, updated_at) VALUES (?, 'domain', ?, NULL, 'verified', 'in_scope', 'manual', ?, ?, 'medium', 'internet', ?, ?)",
      orgId, record.domain, now, now, now, now
    );
    void r;
  }
  audit(orgId, userId, "domain.verified", "verified_domain", domainId, { domain: record.domain, expires }, ip);
  return { ok: true, message: `Ownership of ${record.domain} verified. Verification is valid until ${expires.slice(0, 10)}.` };
}

export function registerDomainAsset(orgId: number, domain: string, userId: number | null) {
  const now = nowIso();
  const existing = get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND asset_type = 'domain' AND hostname = ?", orgId, domain);
  if (existing) return existing.id;
  const r = run(
    "INSERT INTO assets (org_id, asset_type, hostname, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, owner_user_id, created_at, updated_at) VALUES (?, 'domain', ?, 'pending', 'in_scope', 'manual', ?, ?, 'medium', 'internet', ?, ?, ?)",
    orgId, domain, now, now, userId, now, now
  );
  return r.lastInsertRowid;
}

export function approveIpRange(orgId: number, rangeId: number, userId: number, ip: string | null): { ok: boolean; message: string } {
  const rec = get<{ id: number; cidr: string; authorization_doc: string | null; label: string | null }>("SELECT id, cidr, authorization_doc, label FROM authorized_ip_ranges WHERE id = ? AND org_id = ?", rangeId, orgId);
  if (!rec) return { ok: false, message: "IP range not found." };
  if (!rec.authorization_doc || rec.authorization_doc.trim().length < 5) return { ok: false, message: "Documented authorization reference is required before a range can be verified." };
  const [base] = rec.cidr.split("/");
  if (isPrivateOrReservedIp(base)) return { ok: false, message: "Private, loopback and reserved ranges cannot be authorized." };
  const now = nowIso();
  const expires = new Date(Date.now() + IP_RANGE_TTL_DAYS * 86400000).toISOString();
  run("UPDATE authorized_ip_ranges SET status = 'verified', verified_by = ?, verified_at = ?, expires_at = ? WHERE id = ?", userId, now, expires, rangeId);
  // Promote matching inventory IP assets (public + produced by verified host resolution) to verified.
  const assets = all<{ id: number; ip: string }>("SELECT id, ip FROM assets WHERE org_id = ? AND asset_type = 'ip' AND ownership_status = 'pending' AND removed_at IS NULL", orgId);
  for (const a of assets) {
    if (a.ip && !isPrivateOrReservedIp(a.ip) && ipInCidr(a.ip, rec.cidr)) {
      run("UPDATE assets SET ownership_status = 'verified', updated_at = ? WHERE id = ?", now, a.id);
    }
  }
  audit(orgId, userId, "iprange.verified", "authorized_ip_range", rangeId, { cidr: rec.cidr, expires }, ip);
  return { ok: true, message: `IP range ${rec.cidr} authorized until ${expires.slice(0, 10)}.` };
}

export function normalizeCidr(cidr: string): string | null {
  const m = cidr.trim().match(/^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/);
  if (!m) return null;
  const [base, bitsStr] = cidr.trim().split("/");
  const bits = Number(bitsStr);
  if (bits < 16 || bits > 32) return null;
  const baseInt = ipv4ToInt(base);
  if (baseInt === null) return null;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  const net = baseInt & mask;
  const out = [(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join(".");
  return isPrivateOrReservedIp(out) || isPrivateOrReservedIp(base) ? null : `${out}/${bits}`;
}

export function validDomainInput(d: string): boolean {
  return isValidDomain(normalizeDomain(d));
}
