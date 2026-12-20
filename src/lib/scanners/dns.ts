import dns from "node:dns/promises";
import type { CheckResult, FindingDraft } from "../scan-types";
import { ok, info, skipped, unavailable, finding } from "../scan-types";
import { analyzeSPF, spfToCheck, analyzeDMARC, dmarcToCheck, analyzeDKIM, dkimToCheck, caaToCheck, dnssecToCheck, danglingCnameToCheck } from "../analyzers/dns";

export const DEFAULT_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "mandrill", "zoho", "pm"];

export type DnsRecordRow = { record_type: string; name: string; value: string };
export type DnsScanOutput = { checks: CheckResult[]; records: DnsRecordRow[]; ips: string[]; mxHosts: string[] };

function makeResolver() {
  const r = new dns.Resolver({ timeout: 6000, tries: 2 });
  return r;
}

type QueryResult<T> = { ok: true; data: T } | { ok: false; code: string };

async function q<T>(fn: () => Promise<T>): Promise<QueryResult<T>> {
  try {
    return { ok: true, data: await fn() };
  } catch (e: unknown) {
    const code = (e as { code?: string })?.code || "ERR";
    return { ok: false, code };
  }
}

const NX_CODES = new Set(["ENOTFOUND", "NXDOMAIN", "ENODATA"]);

async function dohQuery(name: string, type: string): Promise<{ status: number; answer: { name: string; type: number; TTL: number; data: string }[]; AD: boolean } | null> {
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 7000);
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`, {
      headers: { accept: "application/dns-json" },
      signal: ctrl.signal,
      cache: "no-store",
    });
    clearTimeout(t);
    if (!res.ok) return null;
    const j = (await res.json()) as { Status: number; Answer?: { name: string; type: number; TTL: number; data: string }[]; AD?: boolean };
    return { status: j.Status, answer: j.Answer || [], AD: !!j.AD };
  } catch {
    return null;
  }
}

export async function runDnsChecks(host: string, opts: { rootDomain?: string | null; dkimSelectors?: string[] } = {}): Promise<DnsScanOutput> {
  const r = makeResolver();
  const checks: CheckResult[] = [];
  const records: DnsRecordRow[] = [];
  const ips: string[] = [];
  const mxHosts: string[] = [];
  const module = "dns";

  // ---- Addressing checks for the scanned host ----
  const [a4, a6, cname] = await Promise.all([
    q(() => r.resolve4(host)),
    q(() => r.resolve6(host)),
    q(() => r.resolveCname(host)),
  ]);
  const hasA = a4.ok && a4.data.length > 0;
  const hasAAAA = a6.ok && a6.data.length > 0;
  const hasCname = cname.ok && cname.data.length > 0;
  if (a4.ok) for (const ip of a4.data) { ips.push(ip); records.push({ record_type: "A", name: host, value: ip }); }
  if (a6.ok) for (const ip of a6.data) { ips.push(ip); records.push({ record_type: "AAAA", name: host, value: ip }); }
  if (hasCname) for (const t of (cname as { ok: true; data: string[] }).data) records.push({ record_type: "CNAME", name: host, value: t });

  if (!hasA && !hasAAAA && !hasCname) {
    const code = (!a4.ok && a4.code) || (!a6.ok && a6.code) || "ENODATA";
    if (NX_CODES.has(code)) {
      checks.push({ module, check: `resolve:${host}`, status: "finding", summary: `${host} does not resolve (${code}).`,
        findings: [{ code: "dns_unresolvable", category: "attack_surface", title: "Hostname does not resolve", severity: "low", confidence: "high",
          description: `${host} has no A, AAAA or CNAME record (resolver returned ${code}). The asset may be decommissioned or stale.`,
          businessImpact: "Stale inventory entries reduce accuracy of attack surface reporting.", technicalImpact: "No DNS address records.", exploitability: "unknown",
          evidence: `DNS lookup for ${host}: ${code}`, remediation: "Remove the DNS entry from the inventory or restore the intended DNS record.", remediationSteps: ["Confirm whether the host is still in use.", "Update inventory or DNS."], references: [] }],
        details: { code } });
    } else {
      checks.push(skipped(module, `resolve:${host}`, `DNS resolution failed with ${code}; active checks will be skipped.`, { code }));
    }
  } else {
    checks.push(ok(module, `resolve:${host}`, `Resolves to ${ips.length ? ips.join(", ") : "(CNAME only)"}${hasCname ? "; CNAME: " + (cname as { ok: true; data: string[] }).data.join(", ") : ""}`, { ips, aaaa: a6.ok ? a6.data : [], cname: hasCname ? (cname as { ok: true; data: string[] }).data : [] }));
  }

  // Dangling CNAME
  if (hasCname) {
    for (const target of (cname as { ok: true; data: string[] }).data) {
      const t = await q(() => makeResolver().resolve4(target));
      const t6 = await q(() => makeResolver().resolve6(target));
      const tCname = await q(() => makeResolver().resolveCname(target));
      if (!t.ok && !t6.ok && !tCname.ok && NX_CODES.has(t.code)) {
        checks.push(danglingCnameToCheck(host, target, t.code));
      } else {
        checks.push(ok(module, `cname:${host}`, `CNAME target ${target} resolves.`, { target }));
      }
    }
  }

  // ---- Root-level (email, CAA, DNSSEC, NS) checks ----
  const root = opts.rootDomain;
  if (!root || root !== host) {
    return { checks, records, ips, mxHosts };
  }
  const rootLabel = root;
  const rr = makeResolver();
  const [txt, mx, ns, soa] = await Promise.all([
    q(() => rr.resolveTxt(root)),
    q(() => rr.resolveMx(root)),
    q(() => rr.resolveNs(root)),
    q(() => rr.resolveSoa(root)),
  ]);

  const txtFlat: string[] = txt.ok ? txt.data.map((chunks) => chunks.join("")) : [];
  for (const t of txtFlat) records.push({ record_type: "TXT", name: root, value: t });
  const hasMx = mx.ok && mx.data.length > 0;
  if (mx.ok) for (const m of mx.data) { records.push({ record_type: "MX", name: root, value: `${m.priority} ${m.exchange}` }); mxHosts.push(m.exchange); }
  if (ns.ok) for (const n of ns.data) records.push({ record_type: "NS", name: root, value: n });
  if (soa.ok) records.push({ record_type: "SOA", name: root, value: `${soa.data.nsname} ${soa.data.hostmaster} ${soa.data.serial}` });

  // SPF
  const spf = analyzeSPF(txtFlat);
  const spfCheck = spfToCheck(root, spf, hasMx);
  spfCheck.findings?.forEach((f) => (f.assetLabel = rootLabel));
  checks.push(spfCheck);

  // DMARC
  const dmarcRes = await q(() => makeResolver().resolveTxt(`_dmarc.${root}`));
  const dmarcTxt = dmarcRes.ok ? dmarcRes.data.map((c) => c.join("")) : [];
  if (dmarcRes.ok) for (const t of dmarcTxt) records.push({ record_type: "TXT", name: `_dmarc.${root}`, value: t });
  const dmarc = analyzeDMARC(dmarcTxt);
  const dmarcCheck = dmarcToCheck(root, dmarc);
  dmarcCheck.findings?.forEach((f) => (f.assetLabel = rootLabel));
  checks.push(dmarcCheck);

  // DKIM (only with configured/common selectors)
  const selectors = Array.from(new Set([...(opts.dkimSelectors || []), ...DEFAULT_DKIM_SELECTORS])).slice(0, 25);
  const dkimLookup = new Map<string, string[]>();
  for (const sel of selectors) {
    const res = await q(() => makeResolver().resolveTxt(`${sel}._domainkey.${root}`));
    const vals = res.ok ? res.data.map((c) => c.join("")) : [];
    dkimLookup.set(sel, vals);
    for (const v of vals) records.push({ record_type: "TXT", name: `${sel}._domainkey.${root}`, value: v });
  }
  const dkim = analyzeDKIM(selectors, (sel) => dkimLookup.get(sel) || []);
  const dkimCheck = dkimToCheck(root, dkim);
  dkimCheck.findings?.forEach((f) => (f.assetLabel = rootLabel));
  checks.push(dkimCheck);

  // CAA
  const caaRes = await q(() => r.resolveCaa(root));
  const caaRecords: { critical: number; issue?: string; issuewild?: string; iodef?: string; raw: string }[] = caaRes.ok
    ? caaRes.data.map((c: { critical?: number; issue?: string; issuewild?: string; iodef?: string }) => ({
        critical: c.critical ?? 0, issue: c.issue, issuewild: c.issuewild, iodef: c.iodef,
        raw: [c.issue !== undefined ? `${c.critical ?? 0} issue "${c.issue}"` : null, c.issuewild !== undefined ? `${c.critical ?? 0} issuewild "${c.issuewild}"` : null, c.iodef !== undefined ? `${c.critical ?? 0} iodef "${c.iodef}"` : null].filter(Boolean).join("; "),
      }))
    : [];
  for (const c of caaRecords) records.push({ record_type: "CAA", name: root, value: c.raw });
  const caaCheck = caaToCheck(root, caaRecords);
  caaCheck.findings?.forEach((f) => (f.assetLabel = rootLabel));
  checks.push(caaCheck);

  // DNSSEC via DoH
  const [dsRes, dnskeyRes, adRes] = await Promise.all([dohQuery(root, "DS"), dohQuery(root, "DNSKEY"), dohQuery(root, "A")]);
  if (dsRes === null || dnskeyRes === null) {
    const uc = dnssecToCheck(root, { dsFound: false, dnskeyFound: false, unavailable: true });
    uc.findings?.forEach((f) => (f.assetLabel = rootLabel));
    checks.push(uc);
  } else {
    const dsFound = dsRes.status === 0 && dsRes.answer.some((a) => a.type === 43);
    const dnskeyFound = dnskeyRes.status === 0 && dnskeyRes.answer.some((a) => a.type === 48);
    const validated = adRes ? adRes.AD : undefined;
    const dc = dnssecToCheck(root, { dsFound, dnskeyFound, validated });
    dc.findings?.forEach((f) => (f.assetLabel = rootLabel));
    checks.push(dc);
  }

  // Name server redundancy
  const nsList = ns.ok ? ns.data : [];
  if (nsList.length === 0) {
    checks.push(skipped(module, `ns:${root}`, "NS records could not be retrieved.", { code: ns.ok ? "" : ns.code }));
  } else if (nsList.length === 1) {
    checks.push(finding(module, `ns:${root}`, {
      code: "dns_single_ns", category: "dns_misconfiguration", title: "Only one authoritative name server", severity: "low", confidence: "high",
      description: `The zone ${root} is served by a single name server (${nsList[0]}).`,
      businessImpact: "A failure of that name server makes the domain unavailable.", technicalImpact: "No name server redundancy.", exploitability: "unknown",
      evidence: `NS: ${nsList.join(", ")}`, remediation: "Publish at least two name servers in different networks.", remediationSteps: ["Add secondary name servers at your DNS provider or registrar."], references: ["RFC 1034"],
      assetLabel: rootLabel,
    }, "Only one authoritative name server found.", { ns: nsList }));
  } else {
    checks.push(ok(module, `ns:${root}`, `${nsList.length} authoritative name servers configured.`, { ns: nsList }));
  }

  // SOA / delegation consistency
  if (ns.ok && soa.ok) {
    const soaHost = (soa.data as { nsname?: string }).nsname || "";
    const soaInNs = nsList.some((n) => n.toLowerCase() === soaHost.toLowerCase());
    if (!soaInNs) {
      checks.push(info(module, `delegation:${root}`, `SOA primary (${soaHost}) is not listed among NS records (${nsList.join(", ")}). This can be intentional with hidden primary servers.`, { soaHost, ns: nsList }));
    } else {
      checks.push(ok(module, `delegation:${root}`, `SOA primary ${soaHost} matches an NS record.`, { soaHost }));
    }
  }

  // Sensitive TXT content (only clear markers, not heuristic guessing)
  for (const t of txtFlat) {
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t)) {
      checks.push(finding(module, `txt_sensitive:${root}`, {
        code: "dns_txt_private_key", category: "dns_misconfiguration", title: "TXT record contains private key material", severity: "high", confidence: "high",
        description: "A public TXT record contains what appears to be a private key block. DNS TXT records are public.",
        businessImpact: "Anyone can read the private key and impersonate the associated service.", technicalImpact: "Secret material published in DNS.", exploitability: "easy",
        evidence: `TXT record at ${root} contains a PRIVATE KEY block (value withheld).`,
        remediation: "Remove the TXT record and revoke the key immediately.", remediationSteps: ["Delete the TXT record.", "Revoke and replace the exposed key."], references: [], assetLabel: rootLabel,
      }));
    }
  }

  return { checks, records, ips, mxHosts };
}
