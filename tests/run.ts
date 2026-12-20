// Core test suite. Runs with: bun run tests/run.ts  (uses an isolated temporary SQLite database)
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cfw-test-"));
process.env.CFW_DATA_DIR = tmpDir;
delete process.env.CFW_EMAIL_PROVIDER;

let passed = 0;
let failed = 0;
async function test(name: string, fn: () => void | Promise<void>) {
  try {
    await fn();
    passed++;
    console.log("  ok   " + name);
  } catch (e) {
    failed++;
    console.error("  FAIL " + name + "\n       " + String((e as Error)?.message || e));
  }
}

const rbac = await import("../src/lib/rbac");
const sec = await import("../src/lib/security");
const util = await import("../src/lib/util");
const dnsA = await import("../src/lib/analyzers/dns");
const tlsA = await import("../src/lib/analyzers/tls");
const httpA = await import("../src/lib/analyzers/http");
const stA = await import("../src/lib/analyzers/securitytxt");
const secretA = await import("../src/lib/analyzers/secrets");
const risk = await import("../src/lib/risk");
const db = await import("../src/lib/db");
const plans = await import("../src/lib/plans");
const scope = await import("../src/lib/scope");
const verify = await import("../src/lib/verify");
const worker = await import("../src/lib/worker");
const scoring = await import("../src/lib/scoring");
const reports = await import("../src/lib/reports");
const assistant = await import("../src/lib/assistant");
const i18n = await import("../src/i18n");

console.log("\nRBAC");
await test("viewer roles are read-only", () => {
  for (const role of ["exec_viewer", "customer_viewer", "compliance_reviewer"]) {
    assert.equal(rbac.hasPermission(role, "findings.read"), true);
    for (const p of ["scans.create", "assets.write", "users.manage", "findings.accept_risk", "apikeys.manage"] as const) assert.equal(rbac.hasPermission(role, p), false, `${role} must not have ${p}`);
  }
});
await test("owner and security admin can accept risk; analyst cannot", () => {
  assert.equal(rbac.hasPermission("owner", "findings.accept_risk"), true);
  assert.equal(rbac.hasPermission("security_admin", "findings.accept_risk"), true);
  assert.equal(rbac.hasPermission("analyst", "findings.accept_risk"), false);
  assert.equal(rbac.hasPermission(null, "assets.read"), false);
});
await test("role management boundaries", () => {
  assert.equal(rbac.canManageRole("security_admin", "owner"), false);
  assert.equal(rbac.canManageRole("security_admin", "analyst"), true);
  assert.equal(rbac.canManageRole("owner", "owner"), true);
  assert.equal(rbac.canManageRole("analyst", "owner"), false);
});

console.log("\nAuthentication primitives");
await test("password hashing and verification", () => {
  const h = sec.hashPassword("Str0ngPassword!x");
  assert.notEqual(h, "Str0ngPassword!x");
  assert.equal(sec.verifyPassword("Str0ngPassword!x", h), true);
  assert.equal(sec.verifyPassword("wrong", h), false);
  assert.ok(sec.passwordProblem("short"));
  assert.ok(sec.passwordProblem("alllowercase1"));
  assert.equal(sec.passwordProblem("Str0ngPassword!x"), null);
});
await test("TOTP generation and verification", () => {
  const secret = sec.generateTotpSecret();
  const now = Date.now();
  const code = sec.totpCode(secret, Math.floor(now / 30000));
  assert.equal(sec.verifyTotp(secret, code, now), true);
  assert.equal(sec.verifyTotp(secret, "000000", now), code === "000000");
  assert.equal(sec.verifyTotp("AAAA", code, now), false);
});
await test("API key hashing is irreversible", () => {
  assert.equal(sec.sha256("x").length, 64);
});

console.log("\nNetwork helpers & SSRF protections");
await test("private/reserved IP detection", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.169.254", "::1", "fe80::1", "fd00::1", "0.0.0.0", "100.64.0.1"]) assert.equal(util.isPrivateOrReservedIp(ip), true, ip);
  for (const ip of ["203.0.113.20", "8.8.8.8", "1.1.1.1", "2606:4700::1111"]) assert.equal(util.isPrivateOrReservedIp(ip), false, ip);
});
await test("CIDR matching", () => {
  assert.equal(util.ipInCidr("203.0.113.20", "203.0.113.0/24"), true);
  assert.equal(util.ipInCidr("203.0.114.20", "203.0.113.0/24"), false);
  assert.equal(util.ipInCidr("203.0.113.20", "203.0.113.0/33"), false);
});
await test("CIDR normalization rejects private and oversized ranges", () => {
  assert.equal(verify.normalizeCidr("203.0.113.0/24"), "203.0.113.0/24");
  assert.equal(verify.normalizeCidr("203.0.113.55/28"), "203.0.113.48/28");
  assert.equal(verify.normalizeCidr("10.0.0.0/8"), null);
  assert.equal(verify.normalizeCidr("203.0.113.0/8"), null);
  assert.equal(verify.normalizeCidr("192.168.0.0/16"), null);
});
await test("secret masking never reveals the full value", () => {
  // Built from parts so secret scanners do not treat this test value as a real key.
  const v = "sk_" + "live_" + "51H8xYzABCDEFGH1234567X2";
  const m = util.maskSecret(v);
  assert.ok(!m.includes(v));
  assert.ok(m.includes("*"));
  assert.ok(m.startsWith("sk_live"));
});

console.log("\nSPF analysis");
await test("missing SPF on mail domain is a medium finding", () => {
  const a = dnsA.analyzeSPF([]);
  assert.equal(a.present, false);
  const c = dnsA.spfToCheck("example.com", a, true);
  assert.equal(c.status, "finding");
  assert.equal(c.findings![0].severity, "medium");
  assert.equal(dnsA.spfToCheck("example.com", a, false).status, "info");
});
await test("multiple SPF records are high severity", () => {
  const a = dnsA.analyzeSPF(["v=spf1 ip4:203.0.113.1 -all", "v=spf1 include:_spf.example.com -all"]);
  assert.equal(a.count, 2);
  assert.ok(a.issues.some((i) => i.code === "spf_multiple" && i.severity === "high"));
});
await test("valid strict SPF passes", () => {
  const a = dnsA.analyzeSPF(["v=spf1 ip4:203.0.113.0/24 include:_spf.example.com -all"]);
  assert.equal(a.valid, true);
  assert.equal(a.allPolicy, "hardfail");
  const c = dnsA.spfToCheck("example.com", a, true);
  assert.equal(c.status, "ok");
});
await test("+all is high severity, ~all is low", () => {
  assert.ok(dnsA.analyzeSPF(["v=spf1 +all"]).issues.some((i) => i.code === "spf_allow_all" && i.severity === "high"));
  const soft = dnsA.spfToCheck("example.com", dnsA.analyzeSPF(["v=spf1 ip4:203.0.113.1 ~all"]), true);
  assert.equal(soft.findings![0].code, "spf_softfail");
  assert.equal(soft.findings![0].severity, "low");
});
await test("SPF lookup limit is detected", () => {
  const inc = Array.from({ length: 11 }, (_, i) => `include:s${i}.example.com`).join(" ");
  const a = dnsA.analyzeSPF([`v=spf1 ${inc} -all`]);
  assert.equal(a.lookupLimitExceeded, true);
  assert.equal(a.lookups, 11);
});

console.log("\nDMARC analysis");
await test("missing DMARC is medium severity", () => {
  const c = dnsA.dmarcToCheck("example.com", dnsA.analyzeDMARC([]));
  assert.equal(c.findings![0].code, "dmarc_missing");
  assert.equal(c.findings![0].severity, "medium");
});
await test("p=none is monitoring only (low), p=reject passes", () => {
  const none = dnsA.analyzeDMARC(["v=DMARC1; p=none; rua=mailto:d@example.com"]);
  assert.equal(none.policy, "none");
  const c = dnsA.dmarcToCheck("example.com", none);
  assert.ok(c.findings!.some((f) => f.code === "dmarc_monitor_only" && f.severity === "low"));
  const reject = dnsA.dmarcToCheck("example.com", dnsA.analyzeDMARC(["v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100"]));
  assert.equal(reject.status, "ok");
});
await test("invalid DMARC and partial pct are flagged", () => {
  const bad = dnsA.analyzeDMARC(["v=DMARC1; p=bogus"]);
  assert.equal(bad.valid, false);
  const part = dnsA.dmarcToCheck("example.com", dnsA.analyzeDMARC(["v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"]));
  assert.ok(part.findings!.some((f) => f.code === "dmarc_partial_pct" && f.severity === "medium"));
});

console.log("\nDKIM analysis");
await test("absense of common selectors is inconclusive, not a missing-DKIM claim", () => {
  const a = dnsA.analyzeDKIM(["default", "google"], () => []);
  const c = dnsA.dkimToCheck("example.com", a);
  assert.equal(c.status, "info");
  assert.equal(c.findings![0].code, "dkim_not_confirmed");
  assert.equal(c.findings![0].severity, "info");
});
await test("weak 1024-bit DKIM key is flagged; 2048-bit passes", () => {
  const k1024 = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const k2048 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const weak = dnsA.analyzeDKIM(["s1"], (s) => (s === "s1" ? [`v=DKIM1; k=rsa; p=${k1024}`] : []));
  assert.equal(weak.found[0].keyBits, 1024);
  const c = dnsA.dkimToCheck("example.com", weak);
  assert.ok(c.findings!.some((f) => f.code.includes("dkim_rsa1024")));
  const strong = dnsA.analyzeDKIM(["s1"], (s) => (s === "s1" ? [`v=DKIM1; k=rsa; p=${k2048}`] : []));
  assert.equal(strong.found[0].keyBits, 2048);
  assert.equal(dnsA.dkimToCheck("example.com", strong).status, "ok");
});

console.log("\nTLS & certificate analysis");
const baseCert = {
  hostname: "app.example.com", subject: "CN=app.example.com", issuer: "O=Test CA, CN=R3", san: ["app.example.com"], validFrom: new Date(Date.now() - 10 * 86400000).toISOString(),
  validTo: new Date(Date.now() + 200 * 86400000).toISOString(), fingerprintSha256: "ab".repeat(32), serial: "01", keyType: "rsa", keySize: 2048, selfSigned: false, chainValid: true, chainError: null, tlsVersions: ["TLSv1.2", "TLSv1.3"], cipher: "AES",
};
await test("healthy certificate passes", () => {
  const checks = tlsA.analyzeCertificate(baseCert);
  assert.equal(checks[0].status, "ok");
});
await test("expired certificate is critical; 7-day expiry is critical; 45-day is low", () => {
  const expired = tlsA.analyzeCertificate({ ...baseCert, validTo: new Date(Date.now() - 86400000).toISOString() });
  assert.ok(expired[0].findings!.some((f) => f.code === "tls_cert_expired" && f.severity === "critical"));
  const soon = tlsA.analyzeCertificate({ ...baseCert, validTo: new Date(Date.now() + 5 * 86400000).toISOString() });
  assert.ok(soon[0].findings!.some((f) => f.code.startsWith("tls_cert_expiring") && f.severity === "critical"));
  const mid = tlsA.analyzeCertificate({ ...baseCert, validTo: new Date(Date.now() + 45 * 86400000).toISOString() });
  assert.ok(mid[0].findings!.some((f) => f.severity === "low"));
  const far = tlsA.analyzeCertificate({ ...baseCert, validTo: new Date(Date.now() + 100 * 86400000).toISOString() });
  assert.equal(far[0].status, "ok");
});
await test("hostname mismatch, self-signed, weak key and legacy TLS are detected", () => {
  const mismatch = tlsA.analyzeCertificate({ ...baseCert, san: ["other.example.com"], subject: "CN=other.example.com" });
  assert.ok(mismatch[0].findings!.some((f) => f.code === "tls_hostname_mismatch" && f.severity === "high"));
  const self = tlsA.analyzeCertificate({ ...baseCert, selfSigned: true });
  assert.ok(self[0].findings!.some((f) => f.code === "tls_self_signed"));
  const weakKey = tlsA.analyzeCertificate({ ...baseCert, keySize: 1024 });
  assert.ok(weakKey[0].findings!.some((f) => f.code === "tls_weak_key" && f.severity === "high"));
  const legacy = tlsA.analyzeCertificate({ ...baseCert, tlsVersions: ["TLSv1", "TLSv1.1", "TLSv1.2"] });
  assert.ok(legacy[0].findings!.some((f) => f.code === "tls_weak_protocols" && f.severity === "high"));
});
await test("wildcard hostname matching", () => {
  assert.equal(tlsA.hostnameMatchesCert("api.example.com", { san: ["*.example.com"], subject: "" }), true);
  assert.equal(tlsA.hostnameMatchesCert("a.b.example.com", { san: ["*.example.com"], subject: "" }), false);
  assert.equal(tlsA.hostnameMatchesCert("example.com", { san: ["*.example.com"], subject: "" }), false);
});

console.log("\nHTTP security analysis");
await test("missing headers are graded by impact, not all critical", () => {
  const checks = httpA.analyzeHttpHeaders({ url: "https://app.example.com/", status: 200, headers: {}, setCookies: ["session=abc; Secure; HttpOnly"], isHttps: true });
  const findings = checks[0].findings || [];
  assert.ok(findings.some((f) => f.code === "http_hsts_missing" && f.severity === "medium"));
  assert.ok(findings.some((f) => f.code === "http_csp_missing" && f.severity === "medium"));
  assert.ok(findings.some((f) => f.code === "http_xcto_missing" && f.severity === "low"));
  assert.ok(findings.some((f) => f.code === "http_permissions_policy_missing" && f.severity === "info"));
  assert.ok(!findings.some((f) => f.severity === "critical"));
});
await test("strong headers pass", () => {
  const headers = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin",
  };
  const checks = httpA.analyzeHttpHeaders({ url: "https://app.example.com/", status: 200, headers, setCookies: ["sid=abc; Secure; HttpOnly; SameSite=Lax"], isHttps: true });
  assert.equal(checks[0].status, "ok");
});
await test("insecure cookie is flagged and unsafe CSP is weak", () => {
  const checks = httpA.analyzeHttpHeaders({ url: "https://app.example.com/", status: 200, headers: { "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'", "x-frame-options": "DENY" }, setCookies: ["sid=abc; SameSite=None"], isHttps: true });
  const f = checks[0].findings || [];
  assert.ok(f.some((x) => x.code === "http_cookie_insecure:sid" && x.severity === "medium"));
  assert.ok(f.some((x) => x.code === "http_csp_weak" && x.severity === "low"));
});
await test("HTTPS to HTTP redirect is medium severity; cross-host redirect is not followed", () => {
  const r = httpA.redirectSecurityCheck("https://app.example.com/", "http://app.example.com/", 301, true);
  assert.ok(r.findings!.some((f) => f.code === "http_https_to_http_redirect"));
  const cross = httpA.redirectSecurityCheck("https://app.example.com/", "https://evil.example.net/", 302, true);
  assert.ok(cross.findings!.some((f) => f.code === "http_out_of_scope_redirect" && f.severity === "info"));
  assert.equal(httpA.redirectSecurityCheck("https://app.example.com/", "/login", 302, true).status, "ok");
});

console.log("\nsecurity.txt analysis");
await test("missing security.txt is informational, not a vulnerability", () => {
  const c = stA.securityTxtToCheck("example.com", stA.analyzeSecurityTxt({ found: false }));
  assert.equal(c.findings![0].severity, "info");
  assert.equal(c.findings![0].category, "vulnerability_disclosure");
});
await test("valid security.txt scores high; expired is flagged", () => {
  const body = "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\nPolicy: https://example.com/vdp\nPreferred-Languages: en, fi\nCanonical: https://example.com/.well-known/security.txt\nAcknowledgments: https://example.com/thanks\n";
  const a = stA.analyzeSecurityTxt({ found: true, body, now: new Date("2026-01-01T00:00:00Z") });
  assert.equal(a.errors.length, 0);
  assert.ok(a.readinessScore >= 85, String(a.readinessScore));
  const expired = stA.analyzeSecurityTxt({ found: true, body, now: new Date("2028-01-01T00:00:00Z") });
  const c = stA.securityTxtToCheck("example.com", expired);
  assert.ok(c.findings!.some((f) => f.code === "securitytxt_expired"));
});
await test("missing Contact yields medium finding", () => {
  const a = stA.analyzeSecurityTxt({ found: true, body: "Expires: 2027-01-01T00:00:00Z\n", now: new Date("2026-01-01T00:00:00Z") });
  const c = stA.securityTxtToCheck("example.com", a);
  assert.ok(c.findings!.some((f) => f.code === "securitytxt_contact_missing" && f.severity === "medium"));
});

console.log("\nSecret exposure detection");
await test("detects token patterns and masks values", () => {
  const fake = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
  const content = `// config\nconst token = "${fake}";\n`;
  const det = secretA.scanTextForSecrets(content);
  assert.equal(det.length, 1);
  assert.equal(det[0].ruleId, "github_token");
  assert.equal(det[0].severity, "critical");
  assert.ok(!JSON.stringify(det).includes(fake), "full secret must never appear in detections");
  assert.ok(det[0].masked.includes("*"));
  assert.equal(det[0].line, 2);
});
await test("placeholders are ignored", () => {
  const det = secretA.scanTextForSecrets('api_key = "your_api_key_placeholder_here"');
  assert.ok(!det.some((d) => d.ruleId === "generic_secret_assignment"));
});
await test("private key blocks are critical and binary files are skipped", () => {
  const det = secretA.scanTextForSecrets("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----");
  assert.ok(det.some((d) => d.ruleId === "private_key_block" && d.severity === "critical"));
  assert.equal(secretA.shouldSkipFile("assets/logo.png"), true);
  assert.equal(secretA.shouldSkipFile("package-lock.json"), true);
  assert.equal(secretA.shouldSkipFile("src/app.ts"), false);
  assert.equal(secretA.isProbablyBinary("abc\u0000def"), true);
});

console.log("\nRisk model");
await test("risk score is transparent and monotonic", () => {
  const low = risk.computeFindingRisk({ severity: "low", confidence: "high", businessCriticality: "medium", exposure: "internet", exploitability: "moderate" });
  const high = risk.computeFindingRisk({ severity: "high", confidence: "high", businessCriticality: "medium", exposure: "internet", exploitability: "moderate" });
  const critical = risk.computeFindingRisk({ severity: "critical", confidence: "high", businessCriticality: "critical", exposure: "internet", exploitability: "easy" });
  assert.ok(low.score < high.score && high.score < critical.score);
  assert.equal(critical.score, 100);
  assert.ok(high.reason.includes("Base 75"));
  assert.ok(high.reason.includes("×"));
  const uncertain = risk.computeFindingRisk({ severity: "high", confidence: "low", businessCriticality: "medium", exposure: "internet", exploitability: "moderate" });
  assert.ok(uncertain.score < high.score);
});

console.log("\nTenancy, verification and scan scope");
plans.seedPlansAndDefaults();
const mkOrg = (name: string) => db.run("INSERT INTO organizations (name, created_at) VALUES (?, ?)", name, db.nowIso()).lastInsertRowid;
const orgA = mkOrg("Tenant A");
const orgB = mkOrg("Tenant B");
const userA = db.run("INSERT INTO users (email, password_hash, name, created_at) VALUES (?, 'x', 'A', ?)", "a@test.example", db.nowIso()).lastInsertRowid;
db.run("INSERT INTO organization_memberships (org_id, user_id, role, status, created_at) VALUES (?, ?, 'owner', 'active', ?)", orgA, userA, db.nowIso());
db.run("INSERT INTO verified_domains (org_id, domain, status, method, token, verified_at, expires_at, created_at) VALUES (?, 'alpha.example', 'verified', 'dns_txt', 't1', ?, ?, ?)", orgA, db.nowIso(), new Date(Date.now() + 30 * 86400000).toISOString(), db.nowIso());
db.run("INSERT INTO verified_domains (org_id, domain, status, method, token, verified_at, expires_at, created_at) VALUES (?, 'beta.example', 'verified', 'dns_txt', 't2', ?, ?, ?)", orgB, db.nowIso(), new Date(Date.now() + 30 * 86400000).toISOString(), db.nowIso());
const addHost = (orgId: number, host: string, ownership: string, scopeStatus = "in_scope") =>
  db.run("INSERT INTO assets (org_id, asset_type, hostname, ownership_status, scope_status, discovery_source, first_seen, last_seen, created_at, updated_at) VALUES (?, 'domain', ?, ?, ?, 'manual', ?, ?, ?, ?)", orgId, host, ownership, scopeStatus, db.nowIso(), db.nowIso(), db.nowIso(), db.nowIso()).lastInsertRowid;
const alphaAsset = addHost(orgA, "alpha.example", "pending");

await test("unverified assets cannot be scanned", () => {
  const r = scope.canActivelyScanHost(orgA, "alpha.example");
  assert.equal(r.ok, false);
  assert.match(r.reason || "", /not verified/i);
});
await test("verified asset can be scanned; out-of-scope is blocked", () => {
  db.run("UPDATE assets SET ownership_status = 'verified' WHERE id = ?", alphaAsset);
  assert.equal(scope.canActivelyScanHost(orgA, "alpha.example").ok, true);
  assert.equal(scope.canActivelyScanHost(orgA, "api.alpha.example").ok, false, "unregistered hostname must be blocked");
  db.run("UPDATE assets SET scope_status = 'out_of_scope' WHERE id = ?", alphaAsset);
  assert.equal(scope.canActivelyScanHost(orgA, "alpha.example").ok, false);
  db.run("UPDATE assets SET scope_status = 'in_scope' WHERE id = ?", alphaAsset);
});
await test("cross-tenant isolation: org B cannot scan org A's verified host", () => {
  assert.equal(scope.canActivelyScanHost(orgB, "alpha.example").ok, false);
  assert.equal(scope.verifiedDomainForHost(orgB, "alpha.example"), null);
  const findA = db.get<{ id: number }>("SELECT id FROM assets WHERE org_id = ? AND hostname = 'alpha.example'", orgA);
  assert.ok(findA);
  assert.equal(db.get("SELECT id FROM assets WHERE org_id = ? AND id = ?", orgA, 999999), undefined);
  assert.equal(db.get("SELECT id FROM assets WHERE org_id = ? AND hostname = 'beta.example'", orgA), undefined);
});
await test("expired domain verification blocks scanning", () => {
  db.run("UPDATE verified_domains SET expires_at = ? WHERE org_id = ? AND domain = 'alpha.example'", new Date(Date.now() - 86400000).toISOString(), orgA);
  assert.equal(scope.canActivelyScanHost(orgA, "alpha.example").ok, false);
  db.run("UPDATE verified_domains SET expires_at = ? WHERE org_id = ? AND domain = 'alpha.example'", new Date(Date.now() + 30 * 86400000).toISOString(), orgA);
});
await test("IP range authorization is required for network checks", () => {
  const ipAsset = db.run("INSERT INTO assets (org_id, asset_type, ip, ownership_status, scope_status, discovery_source, first_seen, last_seen, created_at, updated_at) VALUES (?, 'ip', '203.0.113.20', 'verified', 'in_scope', 'dns_resolution', ?, ?, ?, ?)", orgA, db.nowIso(), db.nowIso(), db.nowIso(), db.nowIso()).lastInsertRowid;
  assert.equal(scope.ipAuthorized(orgA, "203.0.113.20"), false, "no authorized range yet");
  const rangeId = db.run("INSERT INTO authorized_ip_ranges (org_id, cidr, label, authorization_doc, status, created_at) VALUES (?, '203.0.113.0/24', 'test', 'DEMO-AUTH-1', 'pending', ?)", orgA, db.nowIso()).lastInsertRowid;
  assert.equal(verify.approveIpRange(orgA, rangeId, userA, null).ok, true);
  assert.equal(scope.ipAuthorized(orgA, "203.0.113.20"), true);
  assert.equal(scope.ipAuthorized(orgB, "203.0.113.20"), false, "other tenants must not be authorized");
  assert.equal(scope.ipAuthorized(orgA, "10.0.0.5"), false, "private IPs are never allowed");
  const noDoc = db.run("INSERT INTO authorized_ip_ranges (org_id, cidr, status, created_at) VALUES (?, '198.51.100.0/28', 'pending', ?)", orgA, db.nowIso()).lastInsertRowid;
  assert.equal(verify.approveIpRange(orgA, noDoc, userA, null).ok, false, "documented authorization required");
  void ipAsset;
});
await test("scan job for unverified target fails at execution and produces no results", async () => {
  const jid = db.run("INSERT INTO scan_jobs (org_id, target, target_type, modules_json, status, created_at) VALUES (?, 'unverified.example', 'domain', ?, 'queued', ?)", orgA, JSON.stringify(["dns", "tls"]), db.nowIso()).lastInsertRowid;
  await worker.executeJob(jid);
  const job = db.get<{ status: string; error: string }>("SELECT status, error FROM scan_jobs WHERE id = ?", jid)!;
  assert.equal(job.status, "failed");
  assert.match(job.error, /Scope validation failed/);
  assert.equal(db.all("SELECT id FROM scan_results WHERE scan_job_id = ?", jid).length, 0);
});
await test("scan job for demo organization is refused (fictional data is never scanned)", async () => {
  const demoOrg = db.run("INSERT INTO organizations (name, is_demo, created_at) VALUES ('Demo', 1, ?)", db.nowIso()).lastInsertRowid;
  addHost(demoOrg, "nordicdigital.example", "verified");
  const jid = db.run("INSERT INTO scan_jobs (org_id, target, target_type, modules_json, status, created_at) VALUES (?, 'nordicdigital.example', 'domain', ?, 'queued', ?)", demoOrg, JSON.stringify(["dns"]), db.nowIso()).lastInsertRowid;
  await worker.executeJob(jid);
  assert.equal(db.get<{ status: string }>("SELECT status FROM scan_jobs WHERE id = ?", jid)!.status, "failed");
});

console.log("\nPosture scoring");
const orgC = mkOrg("Scoring Org");
const scanA = db.run("INSERT INTO scan_jobs (org_id, target, target_type, modules_json, status, started_at, finished_at, created_at) VALUES (?, 'gamma.example', 'domain', ?, 'completed', ?, ?, ?)", orgC, JSON.stringify(["dns", "tls", "http", "disclosure", "network", "secrets", "discovery"]), db.nowIso(), db.nowIso(), db.nowIso()).lastInsertRowid;
const resRow = (module: string) => db.run("INSERT INTO scan_results (org_id, scan_job_id, module, check_name, status, summary, details_json, created_at) VALUES (?, ?, ?, ?, 'ok', 'ok', '{}', ?)", orgC, scanA, module, `${module}:test`, db.nowIso());
["dns", "tls", "http", "disclosure", "network", "secrets", "discovery"].forEach((m) => resRow(m));
const addFinding = (orgId: number, severity: string, category: string, status: string) =>
  db.run("INSERT INTO findings (org_id, category, code, title, description, severity, confidence, status, fingerprint, risk_score, first_detected, last_observed, created_at, updated_at) VALUES (?, ?, ?, ?, 'x', ?, 'high', ?, ?, 50, ?, ?, ?, ?)", orgId, category, `t:${Math.random()}`, "Test finding", severity, status, `fp:${Math.random()}`, db.nowIso(), db.nowIso(), db.nowIso(), db.nowIso()).lastInsertRowid;
await test("an org with no assessments has no score (not assessed)", () => {
  const p = scoring.computePosture(mkOrg("Empty Org"));
  assert.equal(p.score, null);
  assert.equal(p.grade, "N/A");
  assert.equal(p.coverage.percent, 0);
});
await test("open findings reduce the category and overall score; resolved ones do not", () => {
  const before = scoring.computePosture(orgC);
  assert.ok(before.score !== null && before.score > 90, String(before.score));
  const f1 = addFinding(orgC, "high", "tls_weakness", "open");
  const f2 = addFinding(orgC, "critical", "http_security", "resolved");
  const after = scoring.computePosture(orgC);
  assert.ok(after.score! < before.score!, "open high finding must lower the score");
  const tls = after.breakdown.find((b) => b.key === "tls")!;
  assert.equal(tls.score, 75);
  const http = after.breakdown.find((b) => b.key === "http")!;
  assert.equal(http.score, 100, "resolved findings must not reduce the score");
  assert.equal(after.openBySeverity.critical, 0);
  db.run("UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?", db.nowIso(), f1);
  void f2;
  const restored = scoring.computePosture(orgC);
  assert.ok(restored.score! > after.score!);
});
await test("weights are configurable and critical exposure stays counted", () => {
  const orgW = mkOrg("Weights Org");
  const job = db.run("INSERT INTO scan_jobs (org_id, target, target_type, modules_json, status, started_at, finished_at, created_at) VALUES (?, 'w.example', 'domain', '[]', 'completed', ?, ?, ?)", orgW, db.nowIso(), db.nowIso(), db.nowIso()).lastInsertRowid;
  for (const m of ["tls", "http"]) db.run("INSERT INTO scan_results (org_id, scan_job_id, module, check_name, status, summary, details_json, created_at) VALUES (?, ?, ?, 'c', 'ok', 'ok', '{}', ?)", orgW, job, m, db.nowIso());
  db.run("UPDATE organizations SET settings_json = ? WHERE id = ?", JSON.stringify({ score_weights: { tls: 80, http: 20 } }), orgW);
  addFinding(orgW, "critical", "tls_weakness", "open");
  const p = scoring.computePosture(orgW);
  assert.equal(p.weights.tls, 80);
  assert.equal(p.breakdown.find((b) => b.key === "tls")!.score, 60);
  assert.equal(p.openBySeverity.critical, 1);
});

console.log("\nReports");
await test("report snapshots render to JSON, CSV, PDF, DOCX and XLSX", async () => {
  const { id, snapshot } = reports.createReport(orgC, "attack_surface", "json", { locale: "en", userId: null });
  assert.ok(id > 0);
  assert.equal(snapshot.meta.orgName, "Scoring Org");
  assert.ok(snapshot.meta.assessmentId.startsWith("CFW-"));
  assert.ok(snapshot.limitations.length >= 4);
  assert.ok(snapshot.findings.length >= 1);
  const json = await reports.renderReport(snapshot, "json");
  assert.ok(JSON.parse(json.data as string).meta.assessmentId === snapshot.meta.assessmentId);
  const csv = await reports.renderReport(snapshot, "csv");
  assert.ok((csv.data as string).includes("Test finding"));
  const pdf = await reports.renderReport(snapshot, "pdf");
  const pdfBytes = pdf.data as Uint8Array;
  assert.equal(Buffer.from(pdfBytes.slice(0, 5)).toString(), "%PDF-");
  assert.ok(pdfBytes.length > 1000);
  const docx = await reports.renderReport(snapshot, "docx");
  const docxBytes = docx.data as Uint8Array;
  assert.equal(Buffer.from(docxBytes.slice(0, 2)).toString(), "PK");
  const xlsx = await reports.renderReport(snapshot, "xlsx");
  const xlsxBytes = xlsx.data as Uint8Array;
  assert.equal(Buffer.from(xlsxBytes.slice(0, 2)).toString(), "PK");
  const { unzipSync } = await import("fflate");
  const unzipped = unzipSync(xlsxBytes);
  const sheet2 = Buffer.from(unzipped["xl/worksheets/sheet2.xml"]).toString("utf8");
  assert.ok(sheet2.includes("Test finding"));
});
await test("reports are localized (Finnish labels appear in CSV)", async () => {
  const { snapshot } = reports.createReport(orgC, "attack_surface", "csv", { locale: "fi", userId: null });
  const csv = await reports.renderReport(snapshot, "csv");
  assert.ok((csv.data as string).includes("Vakavuus") || (csv.data as string).includes("vakavuus"));
});
await test("report snapshot is reproducible from storage", () => {
  const { id } = reports.createReport(orgC, "executive", "pdf", { locale: "en", userId: null });
  const snap = reports.getReportSnapshot(id, orgC);
  assert.ok(snap);
  assert.equal(snap!.meta.type, "executive");
  assert.equal(reports.getReportSnapshot(id, orgA), null, "cross-tenant report access must fail");
});

console.log("\nLocalization");
await test("all seven languages define every English key with identical placeholders", () => {
  const en = i18n.getDict("en");
  const enKeys = Object.keys(en);
  assert.equal(enKeys.length > 400, true);
  for (const loc of i18n.LOCALES) {
    const d = i18n.getDict(loc);
    const own = loc === "en" ? en : Object.fromEntries(Object.entries(d).filter(([k, v]) => en[k] !== v || true));
    for (const k of enKeys) {
      assert.ok(typeof d[k] === "string" && d[k].length > 0, `${loc} missing ${k}`);
      const ph = (s: string) => (s.match(/\{[a-z_]+\}/g) || []).sort().join(",");
      assert.equal(ph(d[k]), ph(en[k]), `${loc} placeholder mismatch in ${k}`);
    }
    void own;
  }
});
await test("English fallback and interpolation work", () => {
  const t = i18n.translator("en");
  assert.equal(t("onb.progress", { n: 5 }), "Step 5 of 13");
  const txx = i18n.translator("xx");
  assert.equal(txx("nav.pricing"), "Pricing");
  assert.equal(i18n.normalizeLocale("de"), "de");
  assert.equal(i18n.normalizeLocale("nope"), "en");
});

console.log("\nAssistant (local rules, no fabricated data)");
await test("assistant summary is generated from stored findings only", async () => {
  const orgAI = mkOrg("AI Org");
  addFinding(orgAI, "high", "http_security", "open");
  addFinding(orgAI, "low", "email_authentication", "open");
  const res = await assistant.runAssistant(orgAI, "summary", "en", false);
  assert.equal(res.source, "local_rules");
  assert.ok(res.text.includes("Test finding"));
  assert.ok(res.findingsUsed >= 1);
  const ticket = await assistant.runAssistant(orgAI, "ticket", "en", false);
  assert.ok(ticket.text.includes("Verification:"));
  const empty = await assistant.runAssistant(mkOrg("AI Empty"), "prioritize", "en", false);
  assert.ok(empty.text.includes("No open findings"));
});

console.log("\nScheduler");
await test("next run computation respects frequency", () => {
  const from = new Date("2026-01-10T10:00:00Z");
  assert.equal(worker.computeNextRun("daily", null, null, 2, from), "2026-01-11T02:00:00.000Z");
  assert.equal(worker.computeNextRun("custom", 6, null, 2, from), "2026-01-10T16:00:00.000Z");
  const weekly = worker.computeNextRun("weekly", null, 1, 2, from);
  assert.equal(new Date(weekly).getUTCDay(), 1);
  const monthly = worker.computeNextRun("monthly", null, null, 2, from);
  assert.equal(monthly.slice(0, 10), "2026-02-01");
});

console.log(`\n${passed} passed, ${failed} failed`);
try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
process.exit(failed ? 1 : 0);
