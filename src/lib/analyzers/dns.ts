// DNS security analyzers (SPF, DMARC, DKIM, CAA, DNSSEC, CNAME hygiene). No network I/O here.
import crypto from "node:crypto";
import type { CheckResult, FindingDraft } from "../scan-types";

export type SpfAnalysis = {
  present: boolean;
  count: number;
  records: string[];
  valid: boolean;
  syntaxErrors: string[];
  lookups: number;
  lookupTerms: string[];
  lookupLimitExceeded: boolean;
  allPolicy: "hardfail" | "softfail" | "neutral" | "allow" | "none";
  issues: { code: string; severity: "low" | "medium" | "high"; message: string }[];
};

const SPF_LOOKUP_MECHANISMS = ["include", "a", "mx", "ptr", "exists", "redirect"];

export function analyzeSPF(txtRecords: string[]): SpfAnalysis {
  const spf = txtRecords.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const res: SpfAnalysis = {
    present: spf.length > 0, count: spf.length, records: spf, valid: true, syntaxErrors: [], lookups: 0,
    lookupTerms: [], lookupLimitExceeded: false, allPolicy: "none", issues: [],
  };
  if (spf.length === 0) return res;
  if (spf.length > 1) {
    res.valid = false;
    res.issues.push({ code: "spf_multiple", severity: "high", message: "Multiple SPF records exist. Receivers treat multiple SPF records as a permanent error (permerror)." });
  }
  const record = spf[0].trim();
  const tokens = record.split(/\s+/).slice(1);
  let redirectSeen = false;
  let allSeen = 0;
  for (const raw of tokens) {
    let t = raw;
    let qualifier = "+";
    if (/^[+\-~?]/.test(t)) {
      qualifier = t[0];
      t = t.slice(1);
    }
    const m = t.match(/^([a-zA-Z0-9]+)(?::(.*))?$/);
    if (!m) {
      res.syntaxErrors.push(`Unrecognised term "${raw}"`);
      continue;
    }
    const mech = m[1].toLowerCase();
    const value = m[2];
    if (mech === "all") {
      allSeen++;
      if (qualifier === "+") res.issues.push({ code: "spf_allow_all", severity: "high", message: "\"+all\" authorises every server on the internet to send mail as this domain." });
      if (qualifier === "?") res.issues.push({ code: "spf_neutral_all", severity: "medium", message: "\"?all\" gives no guidance to receivers and provides almost no protection." });
      continue;
    }
    if (mech === "redirect") {
      if (redirectSeen) res.syntaxErrors.push("Multiple redirect modifiers are not allowed.");
      redirectSeen = true;
      res.lookupTerms.push("redirect");
      res.lookups++;
      continue;
    }
    if (mech === "include" || mech === "exists") {
      if (!value) res.syntaxErrors.push(`"${mech}" requires a domain value.`);
      res.lookupTerms.push(`${mech}:${value || ""}`);
      res.lookups++;
      continue;
    }
    if (mech === "a" || mech === "mx") {
      res.lookupTerms.push(mech);
      res.lookups++;
      continue;
    }
    if (mech === "ptr") {
      res.lookupTerms.push("ptr");
      res.lookups++;
      res.issues.push({ code: "spf_ptr", severity: "low", message: "\"ptr\" is deprecated and slow. Replace it with \"a\" or \"mx\"." });
      continue;
    }
    if (["ip4", "ip6"].includes(mech)) {
      if (!value) res.syntaxErrors.push(`"${mech}" requires an address.`);
      continue;
    }
    if (mech === "exp") continue;
    if (mech === "v" && value === "spf1") continue;
    // Unknown mechanisms/modifiers are tolerated but noted
    if (!["redirect", "exp"].includes(mech)) {
      if (!["ip4", "ip6", "a", "mx", "ptr", "include", "exists", "all"].includes(mech)) {
        res.syntaxErrors.push(`Unknown mechanism "${mech}".`);
      }
    }
  }
  if (allSeen === 0 && !redirectSeen) {
    res.issues.push({ code: "spf_no_all", severity: "low", message: "The SPF record has no \"all\" mechanism and no redirect, so the default result is neutral." });
  }
  if (allSeen > 1) res.syntaxErrors.push("More than one \"all\" mechanism.");
  if (res.syntaxErrors.length) res.valid = false;
  if (res.lookups > 10) {
    res.lookupLimitExceeded = true;
    res.issues.push({ code: "spf_lookup_limit", severity: "medium", message: `The record uses ${res.lookups} DNS-lookup mechanisms. RFC 7208 limits SPF to 10 lookups; receivers return permerror above the limit.` });
  }
  // Determine effective all policy (first all mechanism in evaluation order is what matters)
  for (const raw of tokens) {
    const m = raw.match(/^([+\-~?]?)all$/i);
    if (m) {
      res.allPolicy = m[1] === "-" ? "hardfail" : m[1] === "~" ? "softfail" : m[1] === "?" ? "neutral" : "allow";
      break;
    }
  }
  if (res.allPolicy === "softfail") res.issues.push({ code: "spf_softfail", severity: "low", message: "\"~all\" (softfail) marks unauthorised senders but does not reject them. \"-all\" provides stronger protection once the record is confirmed complete." });
  // Nested include lookup evaluation is provider-specific; do a conservative note when include count is high.
  const includes = res.lookupTerms.filter((t) => t.startsWith("include:")).length;
  if (includes > 5 && res.lookups <= 10) res.issues.push({ code: "spf_many_includes", severity: "low", message: `The record uses ${includes} include mechanisms; nested lookups may push the total past the 10-lookup limit.` });
  return res;
}

export function spfToCheck(domain: string, analysis: SpfAnalysis, hasMx: boolean): CheckResult {
  const module = "dns";
  const check = `spf:${domain}`;
  const findings: FindingDraft[] = [];
  const base = {
    category: "email_authentication" as const,
    evidence: `TXT records for ${domain}: ${analysis.records.length ? analysis.records.join(" | ") : "(none)"}`,
  };
  if (!analysis.present) {
    if (hasMx) {
      findings.push({
        ...base, code: "spf_missing", title: "SPF record missing", severity: "medium", confidence: "high",
        description: "The domain has MX records but no SPF record. Receivers cannot tell which servers are allowed to send mail for the domain.",
        businessImpact: "Attackers can spoof the domain in email more easily, increasing phishing risk and harming deliverability.",
        technicalImpact: "No authorised sender list is published in DNS; receiving mail systems fall back to SPF None.",
        exploitability: "easy",
        remediation: "Publish a single SPF TXT record that lists all legitimate sending sources and ends with \"-all\".",
        remediationSteps: ["List all legitimate senders (mail provider, web host, CRM).", `Publish TXT v=spf1 ... -all at ${domain}.`, "Wait for DNS propagation and re-scan."],
        references: ["RFC 7208"],
      });
    }
    const res: CheckResult = findings.length
      ? { module, check, status: "finding", summary: "No SPF record found.", findings, details: { analysis } }
      : { module, check, status: "info", summary: "No SPF record. Domain does not publish mail (no MX records), so risk is limited.", details: { analysis } };
    return res;
  }
  if (analysis.count > 1) {
    findings.push({
      ...base, code: "spf_multiple", title: "Multiple SPF records", severity: "high", confidence: "high",
      description: `Found ${analysis.count} SPF records. RFC 7208 allows only one, so receivers return a permanent error.`,
      businessImpact: "SPF provides no protection and legitimate mail may be rejected or marked as spam.",
      technicalImpact: "permerror result for SPF evaluation.", exploitability: "moderate",
      remediation: "Merge the SPF sources into one TXT record and delete the duplicates.",
      remediationSteps: ["Collect authorised senders from all records.", "Publish one merged v=spf1 record.", "Remove duplicate SPF TXT records."],
      references: ["RFC 7208 §3.2"],
    });
  }
  if (analysis.lookupLimitExceeded) {
    findings.push({
      ...base, code: "spf_lookup_limit", title: "SPF exceeds 10 lookup limit", severity: "medium", confidence: "medium",
      description: `The SPF record uses ${analysis.lookups} DNS-lookup terms (${analysis.lookupTerms.join(", ")}).`,
      businessImpact: "Receivers may return permerror and treat legitimate mail as unauthorised.",
      technicalImpact: "SPF evaluation exceeds RFC 7208 lookup budget.", exploitability: "unknown",
      remediation: "Flatten includes or move senders to fewer providers so lookups stay at 10 or fewer.",
      remediationSteps: ["Count lookups for each include.", "Remove unused senders.", "Consider an SPF flattening service."],
      references: ["RFC 7208 §4.6.4"],
    });
  }
  if (analysis.allPolicy === "allow" || analysis.allPolicy === "neutral") {
    findings.push({
      ...base, code: analysis.allPolicy === "allow" ? "spf_allow_all" : "spf_neutral_all",
      title: analysis.allPolicy === "allow" ? "SPF allows all senders (+all)" : "SPF uses neutral ?all",
      severity: analysis.allPolicy === "allow" ? "high" : "medium", confidence: "high",
      description: analysis.allPolicy === "allow" ? "The SPF policy authorises every host on the internet to send email for this domain." : "The SPF policy gives no clear result for unauthorised senders.",
      businessImpact: "Email spoofing is not restricted by SPF.", technicalImpact: "SPF returns Pass for unauthorised senders (+all) or Neutral (?all).",
      exploitability: "easy", remediation: "Restrict the record to known senders and end with \"-all\".",
      remediationSteps: ["Replace +all/?all with -all after listing legitimate senders.", "Re-scan to verify."], references: ["RFC 7208"],
    });
  }
  if (analysis.allPolicy === "softfail" && !findings.some((f) => f.code === "spf_multiple")) {
    findings.push({
      ...base, code: "spf_softfail", title: "SPF uses softfail (~all)", severity: "low", confidence: "high",
      description: "The SPF record ends with \"~all\". Unauthorised mail is marked as SoftFail and may still be delivered.",
      businessImpact: "Spoofed mail is more likely to reach inboxes than with a hard fail.", technicalImpact: "SPF SoftFail for unauthorised senders.",
      exploitability: "moderate", remediation: "After confirming all legitimate senders are listed, change \"~all\" to \"-all\".",
      remediationSteps: ["Review DMARC reports for legitimate sources failing SPF.", "Change ~all to -all."], references: ["RFC 7208"],
    });
  }
  if (!analysis.valid && analysis.syntaxErrors.length) {
    findings.push({
      ...base, code: "spf_syntax", title: "SPF syntax problem", severity: "medium", confidence: "medium",
      description: `SPF parser reported: ${analysis.syntaxErrors.join(" ")}`,
      businessImpact: "Malformed SPF can produce permerror and weaken email authentication.", technicalImpact: "Invalid SPF record syntax.",
      exploitability: "unknown", remediation: "Correct the SPF record syntax and publish one valid record.",
      remediationSteps: analysis.syntaxErrors.map((e) => `Fix: ${e}`), references: ["RFC 7208"],
    });
  }
  const status = findings.length ? "finding" : "ok";
  const summary = findings.length ? findings.map((f) => f.title).join("; ") : `SPF valid (policy: ${analysis.allPolicy}, lookups: ${analysis.lookups}).`;
  return { module, check, status, summary, details: { analysis }, findings: findings.length ? findings : undefined };
}

export type DmarcAnalysis = {
  present: boolean;
  raw?: string;
  tags: Record<string, string>;
  valid: boolean;
  errors: string[];
  policy?: string;
  subdomainPolicy?: string;
  pct?: number;
  hasRua: boolean;
  hasRuf: boolean;
  alignmentSpf?: string;
  alignmentDkim?: string;
  issues: { code: string; severity: "low" | "medium" | "high"; message: string }[];
};

export function analyzeDMARC(txtRecords: string[]): DmarcAnalysis {
  const dmarc = txtRecords.filter((t) => /^v=DMARC1\s*;/i.test(t.trim()));
  const res: DmarcAnalysis = { present: dmarc.length > 0, tags: {}, valid: true, errors: [], hasRua: false, hasRuf: false, issues: [] };
  if (!dmarc.length) return res;
  if (dmarc.length > 1) {
    res.valid = false;
    res.issues.push({ code: "dmarc_multiple", severity: "medium", message: "Multiple DMARC records exist. Receivers will ignore DMARC for this domain." });
  }
  res.raw = dmarc[0].trim();
  // DMARC requires v first and ; separators
  if (!/^v=DMARC1\s*;/i.test(res.raw)) res.errors.push("Record must start with v=DMARC1;");
  const parts = res.raw.split(";").map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    const m = part.match(/^([a-zA-Z0-9]+)\s*=\s*(.*)$/);
    if (!m) {
      res.errors.push(`Invalid tag: ${part}`);
      continue;
    }
    const k = m[1].toLowerCase();
    if (k === "v" && m[2].toUpperCase() !== "DMARC1") res.errors.push("Version must be DMARC1");
    res.tags[k] = m[2].trim();
  }
  const p = (res.tags.p || "").toLowerCase();
  if (!p) res.errors.push("Policy tag p= is required.");
  else if (!["none", "quarantine", "reject"].includes(p)) res.errors.push(`Invalid policy p=${res.tags.p}`);
  else res.policy = p;
  const sp = (res.tags.sp || "").toLowerCase();
  if (sp) {
    if (["none", "quarantine", "reject"].includes(sp)) res.subdomainPolicy = sp;
    else res.errors.push(`Invalid subdomain policy sp=${res.tags.sp}`);
  }
  if (res.tags.pct !== undefined) {
    const pct = Number(res.tags.pct);
    if (!Number.isInteger(pct) || pct < 0 || pct > 100) res.errors.push("pct must be an integer from 0 to 100");
    else res.pct = pct;
  }
  res.hasRua = !!res.tags.rua;
  res.hasRuf = !!res.tags.ruf;
  const aspf = (res.tags.aspf || "r").toLowerCase();
  const adkim = (res.tags.adkim || "r").toLowerCase();
  if (["r", "s"].includes(aspf)) res.alignmentSpf = aspf;
  else res.errors.push("aspf must be r or s");
  if (["r", "s"].includes(adkim)) res.alignmentDkim = adkim;
  else res.errors.push("adkim must be r or s");
  if (res.policy === "none") res.issues.push({ code: "dmarc_monitor_only", severity: "low", message: "DMARC policy is p=none (monitoring only). It does not instruct receivers to quarantine or reject failing mail." });
  if (res.policy === "quarantine") res.issues.push({ code: "dmarc_quarantine", severity: "low", message: "DMARC policy is p=quarantine. Move to p=reject when legitimate mail passes DMARC." });
  if (!res.hasRua) res.issues.push({ code: "dmarc_no_rua", severity: "low", message: "No aggregate reporting address (rua=) is set, so the organisation receives no visibility into failing mail." });
  if (res.pct !== undefined && res.pct < 100) res.issues.push({ code: "dmarc_partial_pct", severity: "medium", message: `DMARC applies to only ${res.pct}% of failing messages (pct=${res.pct}).` });
  if (!res.subdomainPolicy && res.policy && res.policy !== "none") {
    // Default sp is same as p, which is acceptable; no issue.
  }
  if (res.errors.length) res.valid = false;
  return res;
}

export function dmarcToCheck(domain: string, a: DmarcAnalysis): CheckResult {
  const check = `dmarc:${domain}`;
  const findings: FindingDraft[] = [];
  const evidence = `TXT at _dmarc.${domain}: ${a.raw || "(none)"}`;
  if (!a.present) {
    findings.push({
      module: "dns", code: "dmarc_missing", category: "email_authentication", title: "DMARC record missing", severity: "medium", confidence: "high",
      description: `No DMARC record was found at _dmarc.${domain}. Receivers have no policy for handling mail that fails SPF and DKIM.`,
      businessImpact: "The domain can be spoofed more easily in phishing campaigns because no enforcement policy is published.",
      technicalImpact: "DMARC result is None; no alignment policy or reporting is defined.", exploitability: "easy", evidence,
      remediation: "Publish a DMARC TXT record. Start with p=none with a rua= address to collect reports, then move to p=quarantine and p=reject.",
      remediationSteps: [`Create TXT at _dmarc.${domain}: v=DMARC1; p=none; rua=mailto:dmarc@${domain}`, "Monitor aggregate reports for 2-4 weeks.", "Change to p=quarantine, then p=reject.", "Re-scan to confirm."],
      references: ["RFC 7489"],
    });
    return { module: "dns", check, status: "finding", summary: findings[0].title, findings, details: { analysis: a } };
  }
  if (!a.valid) {
    findings.push({
      module: "dns", code: "dmarc_invalid", category: "email_authentication", title: "DMARC record has syntax errors", severity: "medium", confidence: "high",
      description: `The DMARC record could not be parsed cleanly: ${a.errors.join(" ")}`,
      businessImpact: "Receivers may ignore the DMARC record entirely.", technicalImpact: "DMARC record invalid.", exploitability: "moderate", evidence,
      remediation: "Correct the DMARC record syntax (v=DMARC1 must be first, tags separated by semicolons, p= required).",
      remediationSteps: ["Rewrite the record with valid tags.", "Publish and re-scan."], references: ["RFC 7489"],
    });
  }
  if (a.policy === "none" && a.valid) {
    findings.push({
      module: "dns", code: "dmarc_monitor_only", category: "email_authentication", title: "DMARC is in monitoring mode only (p=none)", severity: "low", confidence: "high",
      description: "The DMARC policy is p=none. Failing messages are reported but not quarantined or rejected.",
      businessImpact: "Spoofed messages that fail DMARC can still be delivered.", technicalImpact: "DMARC p=none provides visibility but no enforcement.", exploitability: "moderate", evidence,
      remediation: "After reviewing aggregate reports and confirming legitimate mail passes DMARC, move to p=quarantine and then p=reject.",
      remediationSteps: ["Review rua aggregate reports.", "Fix SPF/DKIM alignment for legitimate senders.", "Set p=quarantine, later p=reject."], references: ["RFC 7489"],
    });
  }
  if (a.policy === "quarantine" && a.valid) {
    findings.push({
      module: "dns", code: "dmarc_quarantine", category: "email_authentication", title: "DMARC enforcement is quarantine, not reject", severity: "low", confidence: "high",
      description: "The DMARC policy is p=quarantine. Failing mail is quarantined rather than rejected.",
      businessImpact: "Spoofed mail may still reach spam folders instead of being blocked.", technicalImpact: "DMARC p=quarantine.", exploitability: "moderate", evidence,
      remediation: "When reporting shows no legitimate failures, move the policy to p=reject.",
      remediationSteps: ["Confirm all legitimate senders pass aligned SPF or DKIM.", "Set p=reject."], references: ["RFC 7489"],
    });
  }
  if (a.pct !== undefined && a.pct < 100) {
    findings.push({
      module: "dns", code: "dmarc_partial_pct", category: "email_authentication", title: "DMARC only applies to part of failing mail", severity: "medium", confidence: "high",
      description: `pct=${a.pct} means the DMARC policy is applied to ${a.pct}% of failing messages.`,
      businessImpact: "Spoofed messages are still delivered in the remaining percentage.", technicalImpact: "DMARC sampling reduces enforcement.", exploitability: "moderate", evidence,
      remediation: "Increase pct to 100 once legitimate mail passes DMARC.", remediationSteps: ["Set pct=100 or remove the pct tag."], references: ["RFC 7489"],
    });
  }
  if (a.valid && !a.hasRua) {
    findings.push({
      module: "dns", code: "dmarc_no_rua", category: "email_authentication", title: "DMARC reporting address missing", severity: "low", confidence: "high",
      description: "The DMARC record has no rua= aggregate reporting address.",
      businessImpact: "The organisation gets no reports about senders failing DMARC.", technicalImpact: "No aggregate reports.", exploitability: "unknown", evidence,
      remediation: `Add rua=mailto:dmarc@${domain} (or a dedicated reporting service) to the DMARC record.`, remediationSteps: ["Add rua= tag.", "Re-scan."], references: ["RFC 7489"],
    });
  }
  const status = findings.length ? "finding" : "ok";
  return {
    module: "dns", check, status,
    summary: findings.length ? findings.map((f) => f.title).join("; ") : `DMARC enforced (p=${a.policy}).`,
    findings: findings.length ? findings : undefined, details: { analysis: a },
  };
}

export type DkimAnalysis = {
  selectorsChecked: string[];
  found: { selector: string; record: string; valid: boolean; keyType?: string; keyBits?: number; revoked: boolean; issues: string[] }[];
  inconclusive: boolean;
};

// DKIM p= is a base64 SubjectPublicKeyInfo (DER). Node crypto parses it when wrapped in PEM.
export function estimateRsaBitsFromPemOrB64(b64: string): number | null {
  try {
    const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g)?.join("\n")}\n-----END PUBLIC KEY-----`;
    const key = crypto.createPublicKey(pem);
    const details = key.asymmetricKeyDetails;
    if (key.asymmetricKeyType === "rsa" && details?.modulusLength) return details.modulusLength;
    if (key.asymmetricKeyType === "ed25519") return 256;
    return null;
  } catch {
    return null;
  }
}

export function analyzeDKIM(selectors: string[], lookup: (selector: string) => string[]): DkimAnalysis {
  const res: DkimAnalysis = { selectorsChecked: selectors, found: [], inconclusive: true };
  for (const sel of selectors) {
    const txts = lookup(sel).filter((t) => /v=DKIM1|(^|;)\s*p=/.test(t));
    for (const raw of txts) {
      const tags: Record<string, string> = {};
      for (const part of raw.split(";")) {
        const m = part.trim().match(/^([a-zA-Z0-9_]+)\s*=\s*(.*)$/s);
        if (m) tags[m[1].toLowerCase()] = m[2].replace(/\s+/g, "");
      }
      const issues: string[] = [];
      const record = raw.replace(/\s+/g, "");
      const p = tags.p ?? "";
      const revoked = p === "";
      let valid = true;
      if (tags.v && tags.v.toUpperCase() !== "DKIM1") { valid = false; issues.push("Version tag must be DKIM1"); }
      if (!("p" in tags)) { valid = false; issues.push("Public key tag p= is missing"); }
      if (revoked) issues.push("Key is revoked (p= is empty)");
      let keyBits: number | null = null;
      if (p) {
        keyBits = estimateRsaBitsFromPemOrB64(p);
        if (keyBits && keyBits < 1024) issues.push(`RSA key is only ${keyBits} bits`);
        else if (keyBits && keyBits > 2048) issues.push(`RSA key is ${keyBits} bits which some receivers treat as oversized`);
      } else if (tags.k !== "ed25519") {
        // p= missing is invalid
      }
      const hints: string[] = [];
      if (tags.h && !tags.h.split(":").includes("from")) hints.push("h= tag does not include \"from\"");
      if (tags.t && tags.t.includes("y")) hints.push("Testing mode (t=y) is still set");
      const keyType = tags.k || "rsa";
      res.found.push({ selector: sel, record, valid, keyType, keyBits: keyBits ?? undefined, revoked, issues: [...issues, ...hints] });
    }
  }
  res.inconclusive = res.found.length === 0;
  return res;
}

export function dkimToCheck(domain: string, a: DkimAnalysis): CheckResult {
  const check = `dkim:${domain}`;
  const findings: FindingDraft[] = [];
  const tested = a.selectorsChecked.length;
  for (const f of a.found) {
    if (f.revoked) continue;
    if (f.keyBits && f.keyBits < 1024) {
      findings.push({
        module: "dns", code: `dkim_weak_key:${f.selector}`, category: "email_authentication", title: "DKIM key is weak (under 1024 bits)", severity: "high", confidence: "high",
        description: `DKIM selector "${f.selector}" publishes a ${f.keyBits}-bit RSA key. RFC 8301 requires at least 1024 bits and recommends 2048.`,
        businessImpact: "DKIM signatures can be forged more easily.", technicalImpact: `Weak DKIM public key (${f.keyBits} bits).`, exploitability: "moderate",
        evidence: `selector ${f.selector}._domainkey.${domain} (key length ${f.keyBits} bits)`,
        remediation: "Rotate to a 2048-bit DKIM key at your mail provider and publish the new record.",
        remediationSteps: ["Generate a 2048-bit DKIM key pair in your mail platform.", "Publish the new selector TXT record.", "Re-scan and retire the weak key."], references: ["RFC 8301", "RFC 6376"],
      });
    } else if (f.keyBits && f.keyBits === 1024) {
      findings.push({
        module: "dns", code: `dkim_rsa1024:${f.selector}`, category: "email_authentication", title: "DKIM key uses 1024-bit RSA", severity: "low", confidence: "high",
        description: `DKIM selector "${f.selector}" uses a 1024-bit RSA key. This is still permitted but 2048-bit is recommended.`,
        businessImpact: "Lower cryptographic margin on email signatures.", technicalImpact: "RSA-1024 DKIM key.", exploitability: "difficult",
        evidence: `selector ${f.selector}._domainkey.${domain} (key length 1024 bits)`,
        remediation: "Plan a rotation to a 2048-bit DKIM key.", remediationSteps: ["Generate a 2048-bit key at your mail provider.", "Publish the new selector."], references: ["RFC 8301"],
      });
    }
    if (!f.valid) {
      findings.push({
        module: "dns", code: `dkim_invalid:${f.selector}`, category: "email_authentication", title: "DKIM record is invalid", severity: "medium", confidence: "medium",
        description: `DKIM selector "${f.selector}" has problems: ${f.issues.join("; ")}`,
        businessImpact: "Signed mail from this selector may fail DKIM verification.", technicalImpact: "Invalid DKIM key record.", exploitability: "unknown",
        evidence: `selector ${f.selector}._domainkey.${domain}: ${f.issues.join("; ")}`,
        remediation: "Correct or remove the invalid DKIM record and verify with your mail provider.", remediationSteps: ["Check the record against RFC 6376.", "Republish the correct key."], references: ["RFC 6376"],
      });
    }
    if (f.issues.some((i) => i.includes("Testing mode"))) {
      findings.push({
        module: "dns", code: `dkim_testing:${f.selector}`, category: "email_authentication", title: "DKIM selector is in testing mode", severity: "low", confidence: "high",
        description: `Selector "${f.selector}" has t=y (testing). Receivers should not treat DKIM failures as suspicious.`,
        businessImpact: "DKIM failures are not enforced while testing mode is set.", technicalImpact: "DKIM t=y flag.", exploitability: "moderate",
        evidence: `selector ${f.selector}._domainkey.${domain}`, remediation: "Remove t=y from the DKIM record after testing.",
        remediationSteps: ["Remove t=y tag.", "Re-scan."], references: ["RFC 6376"],
      });
    }
  }
  if (a.inconclusive) {
    return {
      module: "dns", check, status: "info",
      summary: `No DKIM key found for ${tested} common selector(s). This is not proof that DKIM is missing: custom selectors cannot be discovered without configuration input.`,
      details: { analysis: a },
      findings: [{
        module: "dns", code: "dkim_not_confirmed", category: "email_authentication", title: "DKIM could not be confirmed with common selectors", severity: "info", confidence: "low",
        description: `No DKIM record was found for the ${tested} commonly used selector(s) (${a.selectorsChecked.slice(0, 8).join(", ")}). Many providers use custom selectors, so DKIM may still be configured.`,
        businessImpact: "Unknown. Add your provider's selectors in the domain assessment settings to get a definite answer.",
        technicalImpact: "DKIM selectors are not enumerable; absence of a record for guessed selectors is not evidence of misconfiguration.", exploitability: "unknown",
        evidence: `Tested selectors: ${a.selectorsChecked.join(", ") || "(none)"} at <selector>._domainkey.${domain}`,
        remediation: "Enter the DKIM selector(s) from your mail provider (for example Microsoft 365: selector1, selector2; Google Workspace: google).",
        remediationSteps: ["Find the selector name in your mail provider's DKIM settings.", "Add it to the domain's DKIM selector list in CyberForWhat.", "Re-run the DNS assessment."],
        references: ["RFC 6376"],
      }],
    };
  }
  const status = findings.length ? "finding" : "ok";
  const good = a.found.filter((f) => f.valid && !f.revoked && (f.keyBits === undefined || f.keyBits >= 1024));
  return {
    module: "dns", check, status,
    summary: findings.length ? findings.map((f) => f.title).join("; ") : `DKIM confirmed (${good.length} selector(s) with valid keys).`,
    findings: findings.length ? findings : undefined, details: { analysis: a },
  };
}

export function caaToCheck(domain: string, records: { critical: number; issue?: string; issuewild?: string; iodef?: string; raw: string }[]): CheckResult {
  const check = `caa:${domain}`;
  if (!records.length) {
    return {
      module: "dns", check, status: "info", summary: "No CAA record. Any public CA may issue certificates for this domain.",
      findings: [{
        module: "dns", code: "caa_missing", category: "dns_misconfiguration", title: "No CAA record restricts certificate issuance", severity: "low", confidence: "high",
        description: "The domain publishes no CAA (Certification Authority Authorization) record. Any trusted CA can issue a certificate for it.",
        businessImpact: "Increases the chance of unauthorised certificate issuance through a compromised or mistaken CA request.",
        technicalImpact: "No CAA policy in DNS.", exploitability: "difficult", evidence: `CAA query for ${domain} returned no records.`,
        remediation: "Publish a CAA record that lists your authorised CA(s), for example: 0 issue \"letsencrypt.org\" and an iodef contact.",
        remediationSteps: [`Add CAA record: 0 issue "your-ca.example"`, "Add 0 iodef \"mailto:security@yourdomain\"", "Verify with a CAA query."], references: ["RFC 8659"],
      }],
      details: { records },
    };
  }
  const findings: FindingDraft[] = [];
  const hasWildcard = records.some((r) => r.issuewild);
  const issueAll = records.some((r) => r.raw.replace(/\s+/g, "").includes("issue\";") && /issue\s+"?;/.test(r.raw));
  if (issueAll) {
    findings.push({
      module: "dns", code: "caa_unrestricted", category: "dns_misconfiguration", title: "CAA record permits any CA", severity: "medium", confidence: "high",
      description: "A CAA record contains issue \";\" which authorises any CA to issue certificates.",
      businessImpact: "The CAA policy does not restrict certificate issuance.", technicalImpact: "CAA issue property is empty (any CA allowed).", exploitability: "unknown",
      evidence: records.map((r) => r.raw).join(" | "),
      remediation: "Replace the empty issue property with your authorised CA domain(s).", remediationSteps: ["List authorised CAs in issue properties.", "Re-scan."], references: ["RFC 8659"],
    });
  }
  if (!records.some((r) => r.iodef)) {
    findings.push({
      module: "dns", code: "caa_no_iodef", category: "dns_misconfiguration", title: "CAA record has no violation reporting address (iodef)", severity: "info", confidence: "high",
      description: "The CAA record does not include an iodef property, so CAs cannot report policy violations to you.",
      businessImpact: "Reduced visibility of certificate mis-issuance attempts.", technicalImpact: "No iodef property.", exploitability: "unknown",
      evidence: records.map((r) => r.raw).join(" | "),
      remediation: "Add 0 iodef \"mailto:security@yourdomain\" to the CAA record set.", remediationSteps: ["Add iodef property."], references: ["RFC 8659"],
    });
  }
  void hasWildcard;
  const status = findings.some((f) => f.severity !== "info") ? "finding" : "ok";
  return { module: "dns", check, status, summary: status === "ok" ? `CAA present (${records.length} record(s)).` : findings.map((f) => f.title).join("; "), findings: findings.length ? findings : undefined, details: { records } };
}

export function dnssecToCheck(domain: string, state: { dsFound: boolean; dnskeyFound: boolean; validated?: boolean; unavailable?: boolean }): CheckResult {
  const check = `dnssec:${domain}`;
  if (state.unavailable) {
    return { module: "dns", check, status: "unavailable", summary: "DNSSEC status could not be determined: validation query unavailable.", details: state };
  }
  const findings: FindingDraft[] = [];
  if (!state.dsFound && !state.dnskeyFound) {
    findings.push({
      module: "dns", code: "dnssec_not_enabled", category: "dns_misconfiguration", title: "DNSSEC is not enabled", severity: "low", confidence: "high",
      description: "No DS record exists at the parent zone for this domain, so responses are not cryptographically signed.",
      businessImpact: "Cache-poisoning attacks against the domain are not mitigated by DNSSEC.", technicalImpact: "No DNSSEC chain of trust.", exploitability: "difficult",
      evidence: `No DS or DNSKEY records found for ${domain}.`,
      remediation: "Enable DNSSEC at your DNS provider and publish the DS record at your registrar.",
      remediationSteps: ["Enable DNSSEC signing in your DNS provider.", "Copy the DS record to your registrar.", "Wait for the DS to appear and re-scan."], references: ["RFC 4033", "RFC 8624"],
    });
  } else if (state.dsFound && !state.dnskeyFound) {
    findings.push({
      module: "dns", code: "dnssec_broken_chain", category: "dns_misconfiguration", title: "DNSSEC chain appears broken (DS without DNSKEY)", severity: "high", confidence: "medium",
      description: "A DS record exists at the parent but no DNSKEY record could be retrieved. Validating resolvers will treat the domain as bogus.",
      businessImpact: "Users on validating resolvers may be unable to reach the domain.", technicalImpact: "Broken DNSSEC delegation.", exploitability: "unknown",
      evidence: `DS found for ${domain}; no DNSKEY record returned.`,
      remediation: "Re-publish the DNSKEY record or remove the stale DS record at the registrar.",
      remediationSteps: ["Check DNSKEY in your DNS provider.", "Remove stale DS at the registrar if DNSSEC was disabled."], references: ["RFC 4035"],
    });
  } else if (state.dsFound && state.dnskeyFound && state.validated === false) {
    findings.push({
      module: "dns", code: "dnssec_validation_failed", category: "dns_misconfiguration", title: "DNSSEC validation failed at the recursive resolver", severity: "medium", confidence: "medium",
      description: "The validating resolver did not set the AD (Authenticated Data) flag although DS and DNSKEY records exist.",
      businessImpact: "Clients using validating resolvers may see resolution failures.", technicalImpact: "DNSSEC signature validation not confirmed.", exploitability: "unknown",
      evidence: `DS and DNSKEY present for ${domain}; AD flag not set.`,
      remediation: "Check DNSSEC signatures and key rollover state at your DNS provider.", remediationSteps: ["Verify RRSIG validity at your DNS provider.", "Re-scan after fixing."], references: ["RFC 4035"],
    });
  }
  return {
    module: "dns", check,
    status: !state.dsFound && !state.dnskeyFound ? "finding" : findings.length ? "finding" : "ok",
    summary: !state.dsFound && !state.dnskeyFound ? "DNSSEC is not enabled." : findings.length ? findings.map((f) => f.title).join("; ") : "DNSSEC chain is present and validated.",
    findings: findings.length ? findings : undefined, details: state,
  };
}

export function danglingCnameToCheck(host: string, target: string, errorCode: string): CheckResult {
  return {
    module: "dns", check: `cname:${host}`, status: "finding",
    summary: `${host} CNAME points to ${target} which does not resolve (${errorCode}).`,
    findings: [{
      module: "dns", code: "dns_dangling_cname", category: "dns_misconfiguration", title: "Dangling CNAME reference", severity: "high", confidence: "medium",
      description: `${host} is a CNAME to ${target}, but the target does not resolve. If the target can be registered by a third party, it could be taken over (subdomain takeover).`,
      businessImpact: "A third party could potentially claim the target and serve content under your domain.",
      technicalImpact: `CNAME target ${target} returns ${errorCode}.`, exploitability: "moderate",
      evidence: `${host} CNAME ${target} -> ${errorCode}`,
      remediation: "Remove the CNAME record or point it to a target you control. Confirm the provider has no stale allocation for the name.",
      remediationSteps: ["Confirm the external service is no longer in use.", "Delete or repoint the CNAME record.", "Re-scan."], references: ["CWE-1280"],
    }],
  };
}
