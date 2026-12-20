// Seeds default plans, a platform administrator and the FICTIONAL demo organization "Nordic Digital Systems Oy".
// All demo records are marked is_demo = 1 and are never produced by real scans.
import { all, get, run, nowIso, setSetting, tx, parseJson } from "../src/lib/db";
import { seedPlansAndDefaults, setOrgPlan } from "../src/lib/plans";
import { hashPassword } from "../src/lib/security";
import { computeFindingRisk } from "../src/lib/risk";
import { computePosture } from "../src/lib/scoring";
import { createReport } from "../src/lib/reports";
import type { Severity, Confidence, FindingCategory } from "../src/lib/scan-types";

const iso = (d: Date) => d.toISOString();
const daysFromNow = (n: number) => iso(new Date(Date.now() + n * 86400000));

export function seed() {
  seedPlansAndDefaults();
  const defaults: [string, string][] = [["max_concurrent_jobs", "2"], ["asset_removal_threshold", "3"], ["scan_kill_switch", "0"], ["payment_provider", "not_configured"]];
  for (const [k, v] of defaults) if (!get("SELECT key FROM settings WHERE key = ?", k)) setSetting(k, v);

  // Platform administrator
  if (!get("SELECT id FROM users WHERE email = ?", "admin@cyberforwhat.example")) {
    run("INSERT INTO users (email, password_hash, name, locale, email_verified_at, is_platform_admin, created_at) VALUES (?, ?, ?, 'en', ?, 1, ?)", "admin@cyberforwhat.example", hashPassword(process.env.CFW_ADMIN_PASSWORD || "AdminAccess!2026"), "Platform Administrator", nowIso(), nowIso());
  }

  if (get("SELECT id FROM organizations WHERE is_demo = 1")) {
    return { alreadySeeded: true };
  }

  const now = nowIso();
  const demoOrgId = tx(() => {
    const o = run(
      `INSERT INTO organizations (name, legal_name, trading_name, reg_number, country, address, industry, company_size, security_contact, tech_contact, default_locale, settings_json, brand_json, is_demo, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'en', ?, ?, 1, ?)`,
      "Nordic Digital Systems Oy", "Nordic Digital Systems Oy (Fictional Demo)", "Nordic Digital Systems", "DEMO-0147852", "Finland", "Esimerkkikatu 1, 00100 Helsinki (fictional address)", "SaaS / Technology", "51-200", "security@nordicdigital.example", "ops@nordicdigital.example",
      JSON.stringify({ ai_enabled: true, webhook_url: "", removal_threshold: 3 }), JSON.stringify({ report_brand: "Nordic Digital Systems Oy — Fictional Demo", report_footer: "Fictional demonstration report — not a real assessment" }), now
    );
    return o.lastInsertRowid;
  });
  setOrgPlan(demoOrgId, "enterprise", "Demo organization (fictional data)");

  // Demo user (owner of demo org)
  let demoUserId: number;
  const existingDemoUser = get<{ id: number }>("SELECT id FROM users WHERE email = ?", "demo@cyberforwhat.example");
  if (existingDemoUser) demoUserId = existingDemoUser.id;
  else demoUserId = run("INSERT INTO users (email, password_hash, name, locale, email_verified_at, created_at) VALUES (?, ?, ?, 'en', ?, ?)", "demo@cyberforwhat.example", hashPassword(process.env.CFW_DEMO_PASSWORD || "DemoAccess!2026"), "Nora Virtanen (Demo)", nowIso(), nowIso()).lastInsertRowid;
  run("INSERT OR IGNORE INTO organization_memberships (org_id, user_id, role, status, created_at) VALUES (?, ?, 'owner', 'active', ?)", demoOrgId, demoUserId, now);
  run("INSERT OR IGNORE INTO onboarding_progress (org_id, current_step, completed_json, updated_at) VALUES (?, 13, ?, ?)", demoOrgId, JSON.stringify([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]), now);

  // A second demo team member for remediation assignment
  let demoEngineerId: number;
  const eng = get<{ id: number }>("SELECT id FROM users WHERE email = ?", "engineer@cyberforwhat.example");
  if (eng) demoEngineerId = eng.id;
  else demoEngineerId = run("INSERT INTO users (email, password_hash, name, locale, email_verified_at, created_at) VALUES (?, ?, ?, 'en', ?, ?)", "engineer@cyberforwhat.example", hashPassword(process.env.CFW_DEMO_PASSWORD || "DemoAccess!2026"), "Mikko Laine (Demo Engineer)", nowIso(), nowIso()).lastInsertRowid;
  run("INSERT OR IGNORE INTO organization_memberships (org_id, user_id, role, status, created_at) VALUES (?, ?, 'engineer', 'active', ?)", demoOrgId, demoEngineerId, now);

  // Verified demo domain + authorized demo IP range (RFC 5737 documentation addresses)
  run("INSERT INTO verified_domains (org_id, domain, status, method, token, verified_at, expires_at, last_check_at, last_check_result, created_by, is_demo, created_at) VALUES (?, ?, 'verified', 'dns_txt', 'demo-fictional-token', ?, ?, ?, 'Fictional demo verification.', ?, 1, ?)", demoOrgId, "nordicdigital.example", daysFromNow(-10), daysFromNow(170), now, demoUserId, daysFromNow(-10));
  run("INSERT INTO authorized_ip_ranges (org_id, cidr, label, authorization_doc, status, verified_by, verified_at, expires_at, created_by, created_at) VALUES (?, '203.0.113.0/24', 'Demo documentation range (RFC 5737)', 'Fictional demo authorization letter DEMO-AUTH-203.0.113.0', 'verified', ?, ?, ?, ?, ?)", demoOrgId, demoUserId, daysFromNow(-10), daysFromNow(80), demoUserId, daysFromNow(-10));

  // ---- Assets (fictional) ----
  const asset = (type: string, hostname: string | null, ip: string | null, port: number | null, opts: { ownership?: string; parent?: string | null; source?: string; service?: string; crit?: string; protocol?: string | null; firstSeen?: string } = {}) => {
    const first = opts.firstSeen || daysFromNow(-40);
    return run(
      "INSERT INTO assets (org_id, asset_type, hostname, ip, port, protocol, service, parent_domain, ownership_status, scope_status, discovery_source, first_seen, last_seen, business_criticality, exposure, is_demo, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'in_scope', ?, ?, ?, ?, 'internet', 1, ?, ?)",
      demoOrgId, type, hostname, ip, port, opts.protocol ?? null, opts.service ?? null, opts.parent ?? null, opts.ownership || "verified", opts.source || "manual", first, daysFromNow(-2), opts.crit || "medium", first, now
    ).lastInsertRowid;
  };
  const rootId = asset("domain", "nordicdigital.example", null, null, { source: "manual", crit: "critical", firstSeen: daysFromNow(-40) });
  const appId = asset("subdomain", "app.nordicdigital.example", null, null, { parent: "nordicdigital.example", source: "certificate_transparency", crit: "critical" });
  const apiId = asset("subdomain", "api.nordicdigital.example", null, null, { parent: "nordicdigital.example", source: "certificate_transparency", crit: "high" });
  const mailId = asset("subdomain", "mail.nordicdigital.example", null, null, { parent: "nordicdigital.example", source: "dns_mx", crit: "high" });
  const statusId = asset("subdomain", "status.nordicdigital.example", null, null, { parent: "nordicdigital.example", source: "certificate_transparency", crit: "medium" });
  const stagingId = asset("subdomain", "dev-staging.nordicdigital.example", null, null, { ownership: "pending", parent: "nordicdigital.example", source: "certificate_transparency", crit: "medium", firstSeen: daysFromNow(-2) });
  const legacyId = asset("subdomain", "legacy-portal.nordicdigital.example", null, null, { ownership: "pending", parent: "nordicdigital.example", source: "certificate_transparency", crit: "low", firstSeen: daysFromNow(-2) });

  const ip1 = asset("ip", null, "203.0.113.10", null, { source: "dns_resolution", crit: "high" });
  const ip2 = asset("ip", null, "203.0.113.20", null, { source: "dns_resolution", crit: "critical" });
  const ip3 = asset("ip", null, "203.0.113.30", null, { source: "dns_resolution", crit: "medium" });
  const svc = (ip: string, port: number, service: string, crit = "medium") => asset("service", null, ip, port, { protocol: "tcp", service, source: "network_scan", crit });
  const svcMysql = svc("203.0.113.20", 3306, "mysql", "high");
  const svcRdp = svc("203.0.113.20", 3389, "rdp", "high");
  const svcSsh = svc("203.0.113.20", 22, "ssh", "medium");
  const svcHttps = svc("203.0.113.20", 443, "https", "high");
  const svcStatusHttps = svc("203.0.113.30", 443, "https", "medium");
  const svcSmtp = svc("203.0.113.10", 25, "smtp", "high");
  void svcSsh; void svcHttps; void svcStatusHttps; void svcSmtp;

  const rel = (s: number, t: number, type: string) => run("INSERT OR IGNORE INTO asset_relationships (org_id, source_asset_id, target_asset_id, relation_type, inferred, created_at) VALUES (?, ?, ?, ?, 1, ?)", demoOrgId, s, t, type, now);
  rel(appId, rootId, "subdomain_of"); rel(apiId, rootId, "subdomain_of"); rel(mailId, rootId, "subdomain_of"); rel(statusId, rootId, "subdomain_of"); rel(stagingId, rootId, "subdomain_of"); rel(legacyId, rootId, "subdomain_of");
  rel(appId, ip2, "resolves_to"); rel(apiId, ip2, "resolves_to"); rel(mailId, ip1, "resolves_to"); rel(statusId, ip3, "resolves_to");
  rel(rootId, ip2, "resolves_to");
  rel(svcMysql, ip2, "hosted_on"); rel(svcRdp, ip2, "hosted_on"); rel(svcSsh, ip2, "hosted_on"); rel(svcHttps, ip2, "hosted_on"); rel(svcStatusHttps, ip3, "hosted_on"); rel(svcSmtp, ip1, "hosted_on");

  // DNS records (fictional demo)
  const dns = (name: string, type: string, value: string) => run("INSERT OR IGNORE INTO dns_records (org_id, asset_id, domain, record_type, name, value, first_seen, last_seen, is_demo) VALUES (?, ?, 'nordicdigital.example', ?, ?, ?, ?, ?, 1)", demoOrgId, rootId, type, name, value, daysFromNow(-40), daysFromNow(-2));
  dns("nordicdigital.example", "A", "203.0.113.20");
  dns("nordicdigital.example", "MX", "10 mail.nordicdigital.example");
  dns("nordicdigital.example", "NS", "ns1.nordicdigital.example");
  dns("nordicdigital.example", "NS", "ns2.nordicdigital.example");
  dns("nordicdigital.example", "TXT", "v=spf1 ip4:203.0.113.10 include:_spf.mailprovider.example ~all");
  dns("_dmarc.nordicdigital.example", "TXT", "v=DMARC1; p=none; rua=mailto:dmarc@nordicdigital.example");
  dns("app.nordicdigital.example", "A", "203.0.113.20");
  dns("api.nordicdigital.example", "A", "203.0.113.20");
  dns("status.nordicdigital.example", "A", "203.0.113.30");
  dns("mail.nordicdigital.example", "A", "203.0.113.10");

  // Certificates (fictional)
  const cert = (hostname: string, assetId: number, validToDays: number, issuer: string, fp: string, tls: string[], weak: string[] = []) => {
    const validTo = daysFromNow(validToDays);
    run("INSERT INTO certificates (org_id, asset_id, hostname, port, fingerprint_sha256, subject, issuer, san_json, valid_from, valid_to, serial, key_type, key_size, tls_versions_json, weak_protocols_json, cipher, self_signed, chain_valid, first_seen, last_seen, is_demo) VALUES (?, ?, ?, 443, ?, ?, ?, ?, ?, ?, ?, 'rsa', 2048, ?, ?, 'ECDHE-RSA-AES128-GCM-SHA256', 0, 1, ?, ?, 1)",
      demoOrgId, assetId, hostname, fp, `CN=${hostname}`, issuer, JSON.stringify([hostname]), daysFromNow(validToDays - 90), validTo, `DEMO-${fp.slice(0, 8)}`, JSON.stringify(tls), JSON.stringify(weak), daysFromNow(validToDays - 90), daysFromNow(-2));
    run("INSERT INTO certificate_history (org_id, asset_id, hostname, fingerprint, issuer, valid_to, change_type, observed_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, 'first_seen', ?, 1)", demoOrgId, assetId, hostname, fp, issuer, validTo, daysFromNow(-35));
  };
  cert("app.nordicdigital.example", appId, 21, "O=Demo Let's Encrypt Authority, CN=R3", "a".repeat(64), ["TLSv1.2", "TLSv1.3"]);
  cert("api.nordicdigital.example", apiId, 240, "O=Demo Let's Encrypt Authority, CN=R3", "b".repeat(64), ["TLSv1.1", "TLSv1.2", "TLSv1.3"], ["TLSv1.1"]);
  cert("status.nordicdigital.example", statusId, 10, "O=Demo DigiCert Inc, CN=Demo G2", "c".repeat(64), ["TLSv1.2", "TLSv1.3"]);
  // Replaced certificate history for app
  run("INSERT INTO certificate_history (org_id, asset_id, hostname, fingerprint, issuer, valid_to, change_type, observed_at, is_demo) VALUES (?, ?, 'app.nordicdigital.example', ?, 'O=Demo Let''s Encrypt Authority, CN=R3', ?, 'replaced', ?, 1)", demoOrgId, appId, "9".repeat(64), daysFromNow(-69), daysFromNow(-34));

  // ---- Demo scan jobs + results (for coverage) ----
  const job1 = run("INSERT INTO scan_jobs (org_id, asset_id, target, target_type, modules_json, status, progress, requested_by, started_at, finished_at, summary_json, is_demo, created_at, trigger_source) VALUES (?, ?, 'nordicdigital.example', 'domain', ?, 'completed', 100, ?, ?, ?, ?, 1, ?, 'manual')", demoOrgId, rootId, JSON.stringify(["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"]), demoUserId, daysFromNow(-34), daysFromNow(-34), JSON.stringify({ checks: 46, ok: 22, withFindings: 19, errors: 0, unavailable: 1, demo: true }), daysFromNow(-34)).lastInsertRowid;
  const job2 = run("INSERT INTO scan_jobs (org_id, asset_id, target, target_type, modules_json, status, progress, requested_by, started_at, finished_at, summary_json, is_demo, created_at, trigger_source) VALUES (?, ?, 'nordicdigital.example', 'domain', ?, 'completed', 100, ?, ?, ?, ?, 1, ?, 'schedule')", demoOrgId, rootId, JSON.stringify(["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"]), demoUserId, daysFromNow(-2), daysFromNow(-2), JSON.stringify({ checks: 48, ok: 24, withFindings: 18, errors: 0, unavailable: 0, demo: true }), daysFromNow(-2)).lastInsertRowid;
  const demoResult = (jobId: number, module: string, check: string, status: string, summary: string) => run("INSERT INTO scan_results (org_id, scan_job_id, asset_id, module, check_name, status, summary, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, '{\"demo\":true}', ?)", demoOrgId, jobId, rootId, module, check, status, summary, daysFromNow(jobId === job1 ? -34 : -2));
  demoResult(job1, "discovery", "ct:nordicdigital.example", "info", "Fictional demo: 6 subdomains found in CT logs.");
  demoResult(job1, "dns", "spf:nordicdigital.example", "finding", "Fictional demo: SPF uses softfail (~all).");
  demoResult(job1, "tls", "tls:app.nordicdigital.example", "finding", "Fictional demo: certificate expires in 21 days.");
  demoResult(job1, "http", "http_headers:app.nordicdigital.example", "finding", "Fictional demo: HSTS and CSP missing.");
  demoResult(job1, "network", "ports:203.0.113.20", "finding", "Fictional demo: 4 open ports.");
  demoResult(job1, "secrets", "repo:https://github.com/nordicdigital-example/portal", "finding", "Fictional demo: masked token detected.");
  demoResult(job1, "disclosure", "security_txt:status.nordicdigital.example", "info", "Fictional demo: no security.txt found.");
  demoResult(job2, "discovery", "ct:nordicdigital.example", "info", "Fictional demo: 2 new subdomains discovered.");
  demoResult(job2, "dns", "spf:nordicdigital.example", "finding", "Fictional demo: SPF uses softfail (~all).");
  demoResult(job2, "tls", "tls:app.nordicdigital.example", "finding", "Fictional demo: certificate expires in 21 days.");
  demoResult(job2, "http", "http_headers:api.nordicdigital.example", "finding", "Fictional demo: CSP missing.");
  demoResult(job2, "network", "ports:203.0.113.20", "finding", "Fictional demo: 4 open ports.");
  demoResult(job2, "secrets", "repo:https://github.com/nordicdigital-example/portal", "finding", "Fictional demo: masked token detected.");
  demoResult(job2, "disclosure", "security_txt:status.nordicdigital.example", "info", "Fictional demo: no security.txt found.");

  // ---- Demo findings (fictional) ----
  type DemoFinding = { assetId: number | null; label: string; code: string; category: FindingCategory; title: string; description: string; severity: Severity; confidence: Confidence; exploit: "easy" | "moderate" | "difficult" | "unknown"; status: string; business: string; technical: string; evidence: string; remediation: string; steps: string[]; daysAgo: number };
  const demoFindings: DemoFinding[] = [
    { assetId: null, label: "https://github.com/nordicdigital-example/portal#src/config.ts", code: "secret:github_token:demo01", category: "secret_exposure", title: "Potential GitHub token exposed in public repository nordicdigital-example/portal", description: "Fictional demonstration finding: a value matching a GitHub token pattern was detected in a public file. The value is masked and was not tested.", severity: "critical", confidence: "high", exploit: "easy", status: "in_progress", business: "Anyone can read the repository. A live token could give access to source code and CI.", technical: "Hard-coded access token in public source code.", evidence: "{\"repository\":\"https://github.com/nordicdigital-example/portal\",\"file\":\"src/config.ts\",\"line\":14,\"maskedValue\":\"ghp_****7X2\",\"demo\":true}", remediation: "Revoke the token in GitHub, remove it from history and store the replacement in a secret manager.", steps: ["Revoke the token in GitHub settings.", "Remove the value from the file and git history.", "Add pre-commit secret scanning.", "Store the new token as a CI secret."], daysAgo: 12 },
    { assetId: svcMysql, label: "203.0.113.20:3306", code: "net_exposed_service:mysql:3306", category: "network_exposure", title: "MySQL database reachable from the internet (TCP 3306)", description: "Fictional demonstration finding: TCP port 3306 (mysql) on 203.0.113.20 accepts connections from the internet.", severity: "high", confidence: "high", exploit: "moderate", status: "open", business: "A database that should be internal is reachable by anyone on the internet, which can lead to unauthorised access if it is not hardened.", technical: "Database protocol reachable from the internet.", evidence: "{\"ip\":\"203.0.113.20\",\"port\":3306,\"service\":\"mysql\",\"demo\":true}", remediation: "Remove public access to port 3306. Restrict it to application networks, require VPN/bastion access, and confirm authentication is enabled.", steps: ["Confirm the service owner and business need.", "Restrict the port to allow-listed source networks.", "Enable strong authentication and encrypted transport.", "Re-scan to confirm closure or restriction."], daysAgo: 20 },
    { assetId: svcRdp, label: "203.0.113.20:3389", code: "net_exposed_service:rdp:3389", category: "network_exposure", title: "Remote Desktop Protocol reachable from the internet (TCP 3389)", description: "Fictional demonstration finding: TCP port 3389 (rdp) on 203.0.113.20 accepts connections from the internet.", severity: "high", confidence: "high", exploit: "moderate", status: "acknowledged", business: "Remote Desktop exposed to the internet is a frequent target of credential attacks.", technical: "RDP reachable from the internet.", evidence: "{\"ip\":\"203.0.113.20\",\"port\":3389,\"service\":\"rdp\",\"demo\":true}", remediation: "Restrict RDP with firewall or VPN rules and require MFA.", steps: ["Restrict port 3389 to management networks.", "Require VPN and MFA.", "Re-scan."], daysAgo: 20 },
    { assetId: appId, label: "app.nordicdigital.example", code: "tls_cert_expiring:30", category: "certificate_expiration", title: "TLS certificate expires in 21 day(s)", description: "Fictional demonstration finding: the certificate for app.nordicdigital.example expires in 21 days.", severity: "medium", confidence: "high", exploit: "unknown", status: "open", business: "An outage of HTTPS services is likely if renewal is not completed in time.", technical: "Certificate approaches end of validity.", evidence: "Fictional demo certificate, issuer O=Demo Let's Encrypt Authority, expires in 21 days.", remediation: "Renew the certificate and confirm automated renewal is working.", steps: ["Renew via your CA or ACME client.", "Deploy the certificate and chain.", "Re-scan to verify the new expiry date."], daysAgo: 2 },
    { assetId: statusId, label: "status.nordicdigital.example", code: "tls_cert_expiring:14", category: "certificate_expiration", title: "TLS certificate expires in 10 day(s)", description: "Fictional demonstration finding: the certificate for status.nordicdigital.example expires in 10 days.", severity: "high", confidence: "high", exploit: "unknown", status: "open", business: "An outage of the status page is likely if renewal is not completed in time.", technical: "Certificate approaches end of validity.", evidence: "Fictional demo certificate, issuer O=Demo DigiCert Inc, expires in 10 days.", remediation: "Renew the certificate and confirm automated renewal is working.", steps: ["Renew via your CA.", "Deploy the certificate and chain.", "Re-scan."], daysAgo: 2 },
    { assetId: apiId, label: "api.nordicdigital.example", code: "tls_weak_protocols", category: "tls_weakness", title: "Deprecated TLS protocol version(s) supported: TLSv1.1", description: "Fictional demonstration finding: the endpoint accepts TLS 1.1, which is deprecated by RFC 8996.", severity: "high", confidence: "high", exploit: "moderate", status: "open", business: "Clients may negotiate outdated cryptography.", technical: "TLS 1.1 enabled.", evidence: "TLS versions accepted: TLSv1.1, TLSv1.2, TLSv1.3 (fictional demo).", remediation: "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or newer.", steps: ["Set the server minimum TLS version to 1.2.", "Test legacy clients.", "Re-scan."], daysAgo: 20 },
    { assetId: appId, label: "app.nordicdigital.example", code: "http_hsts_missing", category: "http_security", title: "Strict-Transport-Security (HSTS) header missing", description: "Fictional demonstration finding: the HTTPS response from app.nordicdigital.example does not include HSTS.", severity: "medium", confidence: "high", exploit: "moderate", status: "open", business: "Users without HSTS remain exposed to SSL-stripping downgrade attacks on first visit.", technical: "No HSTS policy.", evidence: "Response headers from https://app.nordicdigital.example (fictional demo): HSTS not present.", remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.", steps: ["Add the header at the CDN or load balancer.", "Increase max-age to one year."], daysAgo: 34 },
    { assetId: apiId, label: "api.nordicdigital.example", code: "http_csp_missing", category: "http_security", title: "Content-Security-Policy header missing", description: "Fictional demonstration finding: the endpoint does not send a Content-Security-Policy header.", severity: "medium", confidence: "high", exploit: "moderate", status: "open", business: "No CSP restriction limits script execution if an injection flaw exists.", technical: "No CSP policy.", evidence: "Response headers from https://api.nordicdigital.example (fictional demo): CSP not present.", remediation: "Deploy a Content-Security-Policy starting in Report-Only mode.", steps: ["Inventory sources in use.", "Deploy Report-Only.", "Fix violations and enforce."], daysAgo: 34 },
    { assetId: appId, label: "app.nordicdigital.example", code: "http_cookie_insecure:session_id", category: "http_security", title: "Cookie \"session_id\" uses insecure settings", description: "Fictional demonstration finding: cookie session_id is missing SameSite.", severity: "low", confidence: "high", exploit: "moderate", status: "open", business: "Session cookies could be sent in cross-site requests.", technical: "Cookie attribute weakness.", evidence: "Set-Cookie session_id: Secure=true HttpOnly=true SameSite=unset (fictional demo).", remediation: "Set SameSite=Lax or Strict on session cookies.", steps: ["Update cookie flags in the framework.", "Re-scan."], daysAgo: 34 },
    { assetId: rootId, label: "nordicdigital.example", code: "dmarc_monitor_only", category: "email_authentication", title: "DMARC is in monitoring mode only (p=none)", description: "Fictional demonstration finding: the DMARC policy is p=none.", severity: "low", confidence: "high", exploit: "moderate", status: "open", business: "Spoofed messages that fail DMARC can still be delivered.", technical: "DMARC p=none provides visibility but no enforcement.", evidence: "TXT _dmarc.nordicdigital.example: v=DMARC1; p=none; rua=mailto:dmarc@nordicdigital.example (fictional demo).", remediation: "Move to p=quarantine and later p=reject after reviewing reports.", steps: ["Review aggregate reports.", "Fix alignment for legitimate senders.", "Set p=quarantine, then p=reject."], daysAgo: 34 },
    { assetId: rootId, label: "nordicdigital.example", code: "spf_softfail", category: "email_authentication", title: "SPF uses softfail (~all)", description: "Fictional demonstration finding: the SPF record ends with ~all.", severity: "low", confidence: "high", exploit: "moderate", status: "open", business: "Spoofed mail is more likely to reach inboxes than with a hard fail.", technical: "SPF SoftFail for unauthorised senders.", evidence: "TXT nordicdigital.example: v=spf1 ip4:203.0.113.10 include:_spf.mailprovider.example ~all (fictional demo).", remediation: "After confirming legitimate senders, change ~all to -all.", steps: ["Review DMARC reports.", "Change ~all to -all."], daysAgo: 34 },
    { assetId: rootId, label: "nordicdigital.example", code: "caa_missing", category: "dns_misconfiguration", title: "No CAA record restricts certificate issuance", description: "Fictional demonstration finding: the domain publishes no CAA record.", severity: "low", confidence: "high", exploit: "difficult", status: "open", business: "Any trusted CA can issue certificates for the domain.", technical: "No CAA policy in DNS.", evidence: "CAA query for nordicdigital.example returned no records (fictional demo).", remediation: "Publish CAA records for your authorised CA and an iodef contact.", steps: ["Add 0 issue for your CA.", "Add 0 iodef mailto:security@nordicdigital.example."], daysAgo: 34 },
    { assetId: rootId, label: "nordicdigital.example", code: "dnssec_not_enabled", category: "dns_misconfiguration", title: "DNSSEC is not enabled", description: "Fictional demonstration finding: no DS record exists for the domain.", severity: "low", confidence: "high", exploit: "difficult", status: "accepted_risk", business: "Cache-poisoning attacks are not mitigated by DNSSEC.", technical: "No DNSSEC chain of trust.", evidence: "No DS or DNSKEY records found for nordicdigital.example (fictional demo).", remediation: "Enable DNSSEC at your DNS provider and publish the DS record at the registrar.", steps: ["Enable DNSSEC signing at DNS provider.", "Add DS at registrar."], daysAgo: 34 },
    { assetId: statusId, label: "status.nordicdigital.example", code: "securitytxt_missing", category: "vulnerability_disclosure", title: "No security.txt vulnerability disclosure file", description: "Fictional demonstration finding: neither /.well-known/security.txt nor /security.txt is published on the status page.", severity: "info", confidence: "high", exploit: "unknown", status: "open", business: "Researchers have no standard contact channel. This is a maturity gap, not a confirmed vulnerability.", technical: "No RFC 9116 security.txt file.", evidence: "Checked https://status.nordicdigital.example/.well-known/security.txt and /security.txt (fictional demo).", remediation: "Publish /.well-known/security.txt with Contact, Expires and Policy fields.", steps: ["Create /.well-known/security.txt.", "Add Contact and Expires."], daysAgo: 34 },
    { assetId: svcSsh, label: "203.0.113.20:22", code: "net_exposed_service:ssh:22", category: "network_exposure", title: "Remote administration service reachable from the internet (TCP 22)", description: "Fictional demonstration finding: TCP port 22 (ssh) accepts connections from the internet. This was later restricted.", severity: "low", confidence: "high", exploit: "unknown", status: "resolved", business: "Review whether this service must be reachable from the internet.", technical: "SSH reachable from the internet.", evidence: "{\"ip\":\"203.0.113.20\",\"port\":22,\"service\":\"ssh\",\"demo\":true}", remediation: "Restrict port 22 to management networks.", steps: ["Restrict to VPN or bastion."], daysAgo: 34 },
  ];

  const findingIds: Record<string, number> = {};
  for (const d of demoFindings) {
    const assetRow = d.assetId ? get<{ business_criticality: string }>("SELECT business_criticality FROM assets WHERE id = ?", d.assetId) : undefined;
    const risk = computeFindingRisk({ severity: d.severity, confidence: d.confidence, businessCriticality: assetRow?.business_criticality || "medium", exposure: "internet", exploitability: d.exploit });
    const first = daysFromNow(-d.daysAgo);
    const resolvedAt = d.status === "resolved" ? daysFromNow(-6) : null;
    const r = run(
      `INSERT INTO findings (org_id, asset_id, asset_label, scan_job_id, category, code, title, description, severity, confidence, business_impact, technical_impact, exploitability, evidence, remediation, remediation_steps_json, references_json, risk_score, risk_reason, status, fingerprint, first_detected, last_observed, resolved_at, is_demo, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
      demoOrgId, d.assetId, d.label, d.daysAgo <= 2 ? job2 : job1, d.category, d.code, d.title, d.description, d.severity, d.confidence, d.business, d.technical, d.exploit, d.evidence, d.remediation, JSON.stringify(d.steps), JSON.stringify(["Fictional demo reference"]), risk.score, risk.reason, d.status, `demo:${d.code}:${d.assetId ?? d.label}`, first, daysFromNow(-2), resolvedAt, first, daysFromNow(-2)
    );
    findingIds[d.code] = r.lastInsertRowid;
    run("INSERT INTO finding_evidence (finding_id, org_id, kind, label, data_json, created_at) VALUES (?, ?, 'evidence', 'Fictional demo observation', ?, ?)", r.lastInsertRowid, demoOrgId, JSON.stringify({ demo: true, evidence: d.evidence }), first);
    run("INSERT INTO finding_history (finding_id, org_id, user_id, action, detail, created_at) VALUES (?, ?, ?, 'created', 'Seeded as fictional demonstration data', ?)", r.lastInsertRowid, demoOrgId, demoUserId, first);
  }
  // Risk acceptance justification for DNSSEC
  run("INSERT INTO risk_acceptances (finding_id, org_id, requested_by, approved_by, justification, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", findingIds["dnssec_not_enabled"], demoOrgId, demoUserId, demoUserId, "Fictional demo: registrar does not yet support DS records; accepted until the planned DNS migration is complete.", daysFromNow(60), daysFromNow(-15));
  run("INSERT INTO finding_history (finding_id, org_id, user_id, action, detail, created_at) VALUES (?, ?, ?, 'risk_accepted', 'Fictional demo risk acceptance with documented justification.', ?)", findingIds["dnssec_not_enabled"], demoOrgId, demoUserId, daysFromNow(-15));

  // Remediation tasks (fictional)
  const task = (findingCode: string, title: string, assignee: number, team: string, priority: string, dueInDays: number, status = "open") =>
    run("INSERT INTO remediation_tasks (org_id, finding_id, title, description, assignee_user_id, team, priority, due_date, status, created_by, created_at, completed_at) VALUES (?, ?, ?, 'Fictional demo remediation task.', ?, ?, ?, ?, ?, ?, ?, ?)",
      demoOrgId, findingIds[findingCode], title, assignee, team, priority, daysFromNow(dueInDays).slice(0, 10), status, demoUserId, daysFromNow(-10), status === "done" ? daysFromNow(-3) : null);
  task("secret:github_token:demo01", "Revoke exposed GitHub token and rotate", demoEngineerId, "Platform Engineering", "critical", -2, "in_progress");
  task("net_exposed_service:mysql:3306", "Restrict MySQL port 3306 to application subnet", demoEngineerId, "Platform Engineering", "high", 5);
  task("tls_cert_expiring:30", "Renew app.nordicdigital.example certificate", demoEngineerId, "Platform Engineering", "medium", 12);
  task("dmarc_monitor_only", "Move DMARC policy from p=none to p=quarantine", demoUserId, "Identity & Email", "low", 20);

  // Monitoring events (fictional)
  const ev = (assetId: number, type: string, summary: string, sev: string, daysAgo: number) => run("INSERT INTO monitoring_events (org_id, asset_id, job_id, event_type, summary, severity, created_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, 1)", demoOrgId, assetId, job2, type, summary, sev, daysFromNow(-daysAgo));
  ev(stagingId, "asset_new", "New subdomain discovered through certificate_transparency: dev-staging.nordicdigital.example (fictional demo). Pending verification.", "medium", 2);
  ev(legacyId, "asset_new", "New subdomain discovered through certificate_transparency: legacy-portal.nordicdigital.example (fictional demo). Pending verification.", "medium", 2);
  ev(appId, "certificate_changed", "Fictional demo: TLS certificate was replaced. Previous expiry -69 days, new expiry +21 days.", "low", 34);
  ev(ip2, "dns_address_changed", "Fictional demo: IP addresses changed: 1 added (203.0.113.20), 1 removed (203.0.113.21).", "medium", 20);
  ev(ip2, "service_new", "Fictional demo: newly open TCP port 3306 detected on 203.0.113.20.", "high", 20);

  // Demo repository (fictional, never scanned)
  run("INSERT INTO repositories (org_id, provider, url, status, verification_note, added_by, last_scanned_at, is_demo, created_at) VALUES (?, 'github', 'https://github.com/nordicdigital-example/portal', 'verified', 'Fictional demo repository.', ?, ?, 1, ?)", demoOrgId, demoUserId, daysFromNow(-2), daysFromNow(-15));

  // Notifications (fictional)
  const notif = (type: string, title: string, body: string, sev: string, daysAgo: number, read = false) => run("INSERT INTO notifications (org_id, user_id, type, title, body, severity, read_at, created_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)", demoOrgId, demoUserId, type, title, body, sev, read ? daysFromNow(-daysAgo + 1) : null, daysFromNow(-daysAgo));
  notif("finding.critical", "Critical finding: Potential GitHub token exposed in public repository (fictional demo)", "Fictional demonstration notification. The value is masked and was not tested.", "critical", 12);
  notif("certificate.expiring", "Certificate for status.nordicdigital.example expires in 10 day(s) (fictional demo)", "Renew and deploy the certificate before it expires.", "high", 2);
  notif("asset.new", "New asset discovered: dev-staging.nordicdigital.example (fictional demo)", "Ownership is pending verification. Approve the asset before scanning it.", "medium", 2, true);
  notif("scan.completed", "Scan completed: nordicdigital.example (fictional demo)", "Checks: 48. Findings in this run: 18. Failed/unavailable checks: 0.", "info", 2, true);

  // Score history (fictional demo trend; latest point is the real computed posture of the demo records)
  const posture = computePosture(demoOrgId);
  const history: [number, number][] = [[-40, 58], [-34, 62], [-21, 60], [-14, 66]];
  for (const [d, score] of history) run("INSERT INTO score_history (org_id, score, grade, breakdown_json, coverage_json, captured_at, is_demo) VALUES (?, ?, ?, '{\"demo\":true}', '{\"demo\":true}', ?, 1)", demoOrgId, score, score >= 70 ? "C" : score >= 60 ? "D" : "E", daysFromNow(d));
  run("INSERT INTO score_history (org_id, score, grade, breakdown_json, coverage_json, captured_at, job_id, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, 1)", demoOrgId, posture.score ?? 0, posture.grade, JSON.stringify({ breakdown: posture.breakdown, openBySeverity: posture.openBySeverity, confidence: posture.confidence, demo: true }), JSON.stringify(posture.coverage), daysFromNow(-2), job2);

  // Sample demo reports built from the stored demo snapshot
  const r1 = createReport(demoOrgId, "executive", "json", { locale: "en", userId: demoUserId });
  const r2 = createReport(demoOrgId, "dns", "json", { locale: "en", userId: demoUserId });
  void r1; void r2;

  return { alreadySeeded: false, demoOrgId, demoUserId, posture };
}

if (import.meta.main) {
  const res = seed();
  console.log("Seed result:", JSON.stringify(res));
  console.log("Demo login: demo@cyberforwhat.example / " + (process.env.CFW_DEMO_PASSWORD || "DemoAccess!2026"));
  console.log("Admin login: admin@cyberforwhat.example / " + (process.env.CFW_ADMIN_PASSWORD || "AdminAccess!2026"));
}

void all; void parseJson;
