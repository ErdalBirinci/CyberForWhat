import type { CheckResult } from "../scan-types";
import { ok, info, unavailable, skipped } from "../scan-types";
import { isValidDomain, normalizeDomain, fetchWithTimeout } from "../util";
import { runDnsChecks, type DnsRecordRow } from "./dns";

export type DiscoveryOutput = {
  checks: CheckResult[];
  discoveredHosts: { hostname: string; source: string }[];
  records: DnsRecordRow[];
  ips: string[];
  relatedNames: { name: string; relation: string }[];
};

/**
 * Passive discovery for a verified root domain:
 *  - Certificate Transparency logs (crt.sh public endpoint) for subdomains
 *  - DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA) for the root domain
 * No brute force or active guessing is performed. Discovered subdomains require ownership approval before scanning.
 */
export async function runDiscovery(rootDomain: string): Promise<DiscoveryOutput> {
  const root = normalizeDomain(rootDomain);
  const checks: CheckResult[] = [];
  const discovered = new Map<string, string>();
  const related: { name: string; relation: string }[] = [];

  try {
    const res = await fetchWithTimeout(`https://crt.sh/?q=${encodeURIComponent("%." + root)}&output=json`, {
      headers: { accept: "application/json", "user-agent": "CyberForWhat-Discovery/1.0" }, timeoutMs: 25000,
    });
    if (!res.ok) {
      checks.push(unavailable("discovery", `ct:${root}`, `Certificate Transparency source (crt.sh) returned HTTP ${res.status}. Subdomain discovery from CT logs was not completed.`, { status: res.status }));
    } else {
      const text = await res.text();
      let rows: { name?: string; common_name?: string }[] = [];
      try {
        const parsed = JSON.parse(text);
        rows = Array.isArray(parsed) ? parsed : [];
      } catch {
        checks.push(unavailable("discovery", `ct:${root}`, "Certificate Transparency source (crt.sh) returned an unreadable response. Subdomain discovery from CT logs was not completed."));
        rows = [];
      }
      if (rows.length) {
        for (const row of rows) {
          const names = String(row.name || row.common_name || "").split(/\s+/);
          for (const raw of names) {
            const h = normalizeDomain(raw.replace(/^\*\./, ""));
            if (h === root || (h.endsWith("." + root) && isValidDomain(h))) {
              if (h !== root && !discovered.has(h)) discovered.set(h, "certificate_transparency");
            }
          }
        }
        checks.push(info("discovery", `ct:${root}`, `Certificate Transparency search returned ${rows.length} certificate log entries and ${discovered.size} unique subdomain name(s). CT logs are partial: a hostname absent from CT is not proven absent.`, { entries: rows.length, subdomains: Array.from(discovered.keys()) }));
      } else if (res.ok && text.trim() === "[]") {
        checks.push(info("discovery", `ct:${root}`, "Certificate Transparency search returned no entries for this domain."));
      }
    }
  } catch (e: unknown) {
    const code = (e as { code?: string })?.code || "network error";
    checks.push(unavailable("discovery", `ct:${root}`, `Certificate Transparency source (crt.sh) could not be reached (${code}). Subdomain discovery from CT logs was not completed.`, { error: code }));
  }

  // DNS security checks belong to the dedicated "dns" module. Discovery only uses the retrieved records and IPs.
  const dns = await runDnsChecks(root, { rootDomain: root });
  // Related names from DNS for the relationship graph
  for (const rec of dns.records) {
    if (rec.record_type === "MX") {
      const mx = rec.value.split(" ")[1] || rec.value;
      related.push({ name: mx, relation: "mx" });
      if (mx.toLowerCase().endsWith("." + root) && isValidDomain(mx) && mx.toLowerCase() !== root && !discovered.has(mx.toLowerCase())) discovered.set(mx.toLowerCase(), "dns_mx");
    }
    if (rec.record_type === "NS") related.push({ name: rec.value, relation: "ns" });
    if (rec.record_type === "CNAME") related.push({ name: rec.value, relation: "cname" });
  }
  if (dns.records.length === 0) {
    checks.push(skipped("discovery", `dns_records:${root}`, "No DNS records were retrieved for the root domain."));
  } else {
    checks.push(ok("discovery", `dns_records:${root}`, `${dns.records.length} DNS record(s) recorded for ${root}.`, { count: dns.records.length }));
  }
  return {
    checks,
    discoveredHosts: Array.from(discovered.entries()).map(([hostname, source]) => ({ hostname, source })),
    records: dns.records,
    ips: dns.ips,
    relatedNames: related,
  };
}
