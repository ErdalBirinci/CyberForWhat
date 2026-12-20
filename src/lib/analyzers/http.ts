// HTTP security header, cookie and redirect analyzers (pure logic).
import type { CheckResult, FindingDraft } from "../scan-types";

export type CookieInfo = {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  domain: string | null;
  path: string | null;
  expires: string | null;
  maxAge: string | null;
  hasExpiry: boolean;
  prefix: string | null;
};

export function parseCookies(setCookies: string[]): CookieInfo[] {
  const out: CookieInfo[] = [];
  for (const raw of setCookies) {
    const parts = raw.split(";").map((p) => p.trim());
    const [nv, ...attrs] = parts;
    const eq = nv.indexOf("=");
    if (eq < 0) continue;
    const name = nv.slice(0, eq).trim();
    if (!name) continue;
    const c: CookieInfo = { name, secure: false, httpOnly: false, sameSite: null, domain: null, path: null, expires: null, maxAge: null, hasExpiry: false, prefix: null };
    if (/^__(Host|Secure)-/i.test(name)) c.prefix = name.split("-")[0] + "-";
    for (const a of attrs) {
      const [k, ...v] = a.split("=");
      const key = k.toLowerCase();
      const val = v.join("=").trim();
      if (key === "secure") c.secure = true;
      else if (key === "httponly") c.httpOnly = true;
      else if (key === "samesite") c.sameSite = val.toLowerCase();
      else if (key === "domain") c.domain = val.toLowerCase();
      else if (key === "path") c.path = val;
      else if (key === "expires") { c.expires = val; c.hasExpiry = true; }
      else if (key === "max-age") { c.maxAge = val; c.hasExpiry = true; }
    }
    out.push(c);
  }
  return out;
}

function cspDirectives(csp: string): Record<string, string[]> {
  const d: Record<string, string[]> = {};
  for (const part of csp.split(";")) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (!toks.length) continue;
    d[toks[0].toLowerCase()] = toks.slice(1);
  }
  return d;
}

export type HttpObservation = {
  url: string;
  finalUrl?: string;
  status?: number;
  headers: Record<string, string | string[] | undefined>;
  setCookies: string[];
  isHttps: boolean;
  etag?: string | null;
  server?: string | null;
};

function h(headers: HttpObservation["headers"], name: string): string | null {
  const v = headers[name.toLowerCase()] ?? headers[name];
  if (Array.isArray(v)) return v.join(", ");
  return typeof v === "string" ? v : null;
}

export function analyzeHttpHeaders(obs: HttpObservation, opts: { isWebApp?: boolean } = {}): CheckResult[] {
  const checks: CheckResult[] = [];
  const findings: FindingDraft[] = [];
  const host = (() => { try { return new URL(obs.url).host; } catch { return obs.url; } })();
  const ctx = opts.isWebApp === false ? "API endpoint" : "web endpoint";

  // HSTS
  const hsts = h(obs.headers, "strict-transport-security");
  if (!hsts) {
    if (obs.isHttps) {
      findings.push({
        module: "http", code: "http_hsts_missing", category: "http_security", title: "Strict-Transport-Security (HSTS) header missing", severity: "medium", confidence: "high",
        description: `The HTTPS response from ${host} does not include a Strict-Transport-Security header.`,
        businessImpact: "Users without HSTS remain exposed to SSL-stripping downgrade attacks on first visit.",
        technicalImpact: "No HSTS policy instructing browsers to use HTTPS only.", exploitability: "moderate",
        evidence: `Response headers from ${obs.url}: HSTS not present`,
        remediation: "Add the header Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload only when ready).",
        remediationSteps: ["Configure the header on the web server, load balancer or CDN.", "Start with a short max-age, then increase to 1 year.", "Add includeSubDomains once all subdomains use HTTPS."], references: ["RFC 6797"],
      });
    }
  } else {
    const maxAge = Number(hsts.match(/max-age=(\d+)/i)?.[1] ?? 0);
    if (maxAge < 15552000) {
      findings.push({
        module: "http", code: "http_hsts_weak", category: "http_security", title: "HSTS max-age is short", severity: "low", confidence: "high",
        description: `HSTS max-age is ${maxAge} seconds; at least 15552000 (180 days) is recommended.`,
        businessImpact: "Protection against protocol downgrade is short-lived.", technicalImpact: "Weak HSTS policy.", exploitability: "moderate",
        evidence: `Strict-Transport-Security: ${hsts}`,
        remediation: "Increase max-age to at least 15552000, preferably 31536000.",
        remediationSteps: ["Set max-age=31536000; includeSubDomains."], references: ["RFC 6797"],
      });
    }
  }

  // CSP
  const csp = h(obs.headers, "content-security-policy");
  if (!csp) {
    findings.push({
      module: "http", code: "http_csp_missing", category: "http_security", title: "Content-Security-Policy header missing", severity: "medium", confidence: "high",
      description: `The ${ctx} ${host} does not send a Content-Security-Policy header. CSP is a defence-in-depth control against cross-site scripting and content injection.`,
      businessImpact: "If an injection flaw exists, the browser has no CSP restriction limiting script execution.",
      technicalImpact: "No CSP policy; no restriction on script sources or framing.", exploitability: "moderate",
      evidence: `Response headers from ${obs.url}: Content-Security-Policy not present`,
      remediation: "Define a Content-Security-Policy that allows only required sources. Start in Report-Only mode, then enforce.",
      remediationSteps: ["Inventory scripts, styles, fonts and frames in use.", "Deploy Content-Security-Policy-Report-Only with reporting.", "Fix violations and switch to enforcement.", "Avoid 'unsafe-inline' and 'unsafe-eval'."], references: ["W3C CSP Level 3", "OWASP Secure Headers"],
    });
  } else {
    const d = cspDirectives(csp);
    const issues: string[] = [];
    const scriptSrc = d["script-src"] || d["default-src"] || [];
    if (scriptSrc.some((s) => s.toLowerCase() === "'unsafe-inline'")) issues.push("'unsafe-inline' allowed for scripts");
    if (scriptSrc.some((s) => s.toLowerCase() === "'unsafe-eval'")) issues.push("'unsafe-eval' allowed for scripts");
    if ((d["default-src"] || []).includes("*") || scriptSrc.includes("*")) issues.push("wildcard source allowed");
    if (!d["frame-ancestors"] && !h(obs.headers, "x-frame-options")) issues.push("clickjacking not restricted (no frame-ancestors or X-Frame-Options)");
    if (issues.length) {
      findings.push({
        module: "http", code: "http_csp_weak", category: "http_security", title: "Content-Security-Policy is weak", severity: "low", confidence: "high",
        description: `CSP issues found: ${issues.join("; ")}.`,
        businessImpact: "CSP provides reduced protection against script injection.", technicalImpact: "Permissive CSP directives.", exploitability: "moderate",
        evidence: `Content-Security-Policy: ${csp.slice(0, 400)}`, remediation: "Tighten the CSP: remove unsafe-inline/unsafe-eval (use nonces or hashes), remove wildcards and add frame-ancestors 'none' or 'self'.",
        remediationSteps: ["Replace inline scripts with external files or nonces.", "Remove wildcard sources.", "Add frame-ancestors 'self'."], references: ["W3C CSP Level 3"],
      });
    }
  }

  // X-Content-Type-Options
  if (!/nosniff/i.test(h(obs.headers, "x-content-type-options") || "")) {
    findings.push({
      module: "http", code: "http_xcto_missing", category: "http_security", title: "X-Content-Type-Options: nosniff header missing", severity: "low", confidence: "high",
      description: "Browsers may MIME-sniff responses, which can turn uploaded content into executable script in some situations.",
      businessImpact: "Increased risk from content-type confusion attacks.", technicalImpact: "MIME sniffing not disabled.", exploitability: "difficult",
      evidence: `Response headers from ${obs.url}: X-Content-Type-Options not set to nosniff`,
      remediation: "Add the header X-Content-Type-Options: nosniff.", remediationSteps: ["Add header at web server/CDN."], references: ["OWASP Secure Headers"],
    });
  }

  // Frame protection
  const xfo = h(obs.headers, "x-frame-options");
  if (!xfo && !(csp && cspDirectives(csp)["frame-ancestors"])) {
    findings.push({
      module: "http", code: "http_frame_protection_missing", category: "http_security", title: "Clickjacking protection missing (X-Frame-Options and CSP frame-ancestors)", severity: "low", confidence: "high",
      description: "The response can be embedded in a frame on another site.",
      businessImpact: "Users could be tricked into clicking interface elements on another site (clickjacking).", technicalImpact: "No frame embedding restriction.", exploitability: "moderate",
      evidence: `Response headers from ${obs.url}: neither X-Frame-Options nor CSP frame-ancestors present`,
      remediation: "Add Content-Security-Policy frame-ancestors 'none' (preferred) or X-Frame-Options: DENY.",
      remediationSteps: ["Add frame-ancestors 'none' to CSP.", "Also set X-Frame-Options: DENY for old browsers."], references: ["OWASP Clickjacking Defence"],
    });
  }

  // Referrer-Policy
  if (!h(obs.headers, "referrer-policy")) {
    findings.push({
      module: "http", code: "http_referrer_policy_missing", category: "http_security", title: "Referrer-Policy header missing", severity: "low", confidence: "high",
      description: "Full URLs (including query parameters) may be sent as referrer to other origins.",
      businessImpact: "Potentially sensitive URL paths or tokens could leak to third parties through the Referer header.", technicalImpact: "Browser default referrer policy applies.", exploitability: "difficult",
      evidence: `Response headers from ${obs.url}: Referrer-Policy not present`,
      remediation: "Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).", remediationSteps: ["Add the header at the server/CDN."], references: ["W3C Referrer Policy"],
    });
  }

  // Permissions-Policy
  if (!h(obs.headers, "permissions-policy")) {
    findings.push({
      module: "http", code: "http_permissions_policy_missing", category: "http_security", title: "Permissions-Policy header missing", severity: "info", confidence: "high",
      description: "The response does not declare a Permissions-Policy restricting browser features such as camera, microphone or geolocation.",
      businessImpact: "Third-party or injected content can request powerful browser features when embedded.", technicalImpact: "No Permissions-Policy.", exploitability: "difficult",
      evidence: `Response headers from ${obs.url}: Permissions-Policy not present`,
      remediation: "Add Permissions-Policy: camera=(), microphone=(), geolocation=() and enable only required features.", remediationSteps: ["Add header with disabled unused features."], references: ["W3C Permissions Policy"],
    });
  }

  // Cross-origin isolation headers (informational)
  const coop = h(obs.headers, "cross-origin-opener-policy");
  const corp = h(obs.headers, "cross-origin-resource-policy");
  const coep = h(obs.headers, "cross-origin-embedder-policy");
  if (!coop || !corp) {
    const missing = [!coop ? "Cross-Origin-Opener-Policy" : null, !corp ? "Cross-Origin-Resource-Policy" : null].filter(Boolean).join(", ");
    findings.push({
      module: "http", code: "http_cross_origin_headers", category: "http_security", title: `Optional cross-origin isolation header(s) missing: ${missing}`, severity: "info", confidence: "high",
      description: `${missing} not set. These headers add defence against cross-origin data leaks (Spectre-class side channels, cross-origin opener attacks).`,
      businessImpact: "Minor reduction in browser isolation hardening.", technicalImpact: "Cross-origin isolation not configured.", exploitability: "difficult",
      evidence: `COOP=${coop || "(none)"} CORP=${corp || "(none)"} COEP=${coep || "(none)"}`,
      remediation: "Set Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin where compatible.", remediationSteps: ["Test compatibility with cross-origin embeds.", "Add headers."], references: ["WHATWG HTML", "Fetch Standard"],
    });
  }

  // Cookies
  const cookies = parseCookies(obs.setCookies);
  for (const c of cookies) {
    const problems: string[] = [];
    if (obs.isHttps && !c.secure) problems.push("missing Secure attribute");
    if (!c.httpOnly) problems.push("missing HttpOnly attribute");
    if (!c.sameSite) problems.push("no SameSite attribute");
    if (c.sameSite === "none" && !c.secure) problems.push("SameSite=None without Secure");
    if (c.prefix === "__Host-" && !(c.secure && c.path === "/" && !c.domain)) problems.push("__Host- prefix requirements not met");
    if (problems.length) {
      const sev = (!c.secure && obs.isHttps) || (c.sameSite === "none" && !c.secure) ? "medium" : "low";
      findings.push({
        module: "http", code: `http_cookie_insecure:${c.name}`, category: "http_security", title: `Cookie "${c.name}" uses insecure settings`, severity: sev, confidence: "high",
        description: `Cookie "${c.name}" has: ${problems.join(", ")}.`,
        businessImpact: "Session or preference cookies could be read by scripts or sent over insecure channels.", technicalImpact: "Cookie attribute weaknesses.", exploitability: "moderate",
        evidence: `Set-Cookie for "${c.name}": Secure=${c.secure} HttpOnly=${c.httpOnly} SameSite=${c.sameSite || "unset"} Domain=${c.domain || "host-only"} Path=${c.path || "unset"}`,
        remediation: "Set Secure, HttpOnly and an explicit SameSite value (Lax or Strict) on session cookies. Remove Domain if not needed.",
        remediationSteps: ["Update cookie flags in the application framework.", "Use __Host- prefix for sensitive cookies.", "Re-scan."], references: ["RFC 6265bis", "OWASP Session Management"],
      });
    }
  }

  // Redirect observation
  if (obs.status && obs.status >= 300 && obs.status < 400) {
    const loc = h(obs.headers, "location");
    findings.push({
      module: "http", code: "http_redirect_not_followed", category: "http_security", title: `Endpoint redirects (${obs.status})`, severity: "info", confidence: "high",
      description: `The endpoint returned a redirect${loc ? ` to ${loc}` : ""}. The redirect was not followed automatically outside the authorized scope.`,
      businessImpact: "No direct impact; review the redirect target.", technicalImpact: "HTTP redirect observed.", exploitability: "unknown",
      evidence: `Status ${obs.status}; Location: ${loc || "(none)"}`, remediation: "Confirm the redirect target is intended and in scope.", remediationSteps: ["Review redirect configuration."], references: [],
    });
  }

  // Server banner
  const server = obs.server || h(obs.headers, "server");
  if (server && /\d/.test(server)) {
    findings.push({
      module: "http", code: "http_server_banner", category: "http_security", title: "Server banner reveals software version", severity: "info", confidence: "high",
      description: `The Server header exposes "${server}". Version details help attackers match known issues to your stack.`,
      businessImpact: "Minor information disclosure that helps reconnaissance.", technicalImpact: "Verbose Server header.", exploitability: "easy",
      evidence: `Server: ${server}`, remediation: "Remove version details from the Server header.", remediationSteps: ["Configure the server to hide its version token."], references: ["OWASP Secure Headers"],
    });
  }

  // Aggregate
  const nonInfo = findings.filter((f) => f.severity !== "info");
  checks.push({
    module: "http", check: `http_headers:${host}`, status: nonInfo.length ? "finding" : findings.length ? "info" : "ok",
    summary: findings.length ? findings.map((f) => f.title).join("; ") : "All assessed HTTP security headers are present.",
    findings: findings.length ? findings : undefined,
    details: { url: obs.url, status: obs.status, isHttps: obs.isHttps, cookies, headerNames: Object.keys(obs.headers) },
  });
  return checks;
}

export function redirectSecurityCheck(fromUrl: string, toLocation: string | null, status: number | null, sameSiteOnly: boolean): CheckResult {
  const module = "http";
  const check = `redirect:${fromUrl}`;
  if (!toLocation) return { module, check, status: "ok", summary: `No insecure redirect observed (status ${status ?? "unknown"}).` };
  let target: URL | null = null;
  try { target = new URL(toLocation, fromUrl); } catch { target = null; }
  if (!target) return { module, check, status: "info", summary: `Redirect location "${toLocation}" could not be parsed.` };
  const findings: FindingDraft[] = [];
  if (fromUrl.startsWith("https:") && target.protocol === "http:") {
    findings.push({
      module, code: "http_https_to_http_redirect", category: "http_security", title: "HTTPS endpoint redirects to plain HTTP", severity: "medium", confidence: "high",
      description: `A request to ${fromUrl} redirects to an unencrypted URL (${target.origin}).`,
      businessImpact: "Traffic can be intercepted or modified in transit.", technicalImpact: "Downgrade from HTTPS to HTTP.", exploitability: "moderate",
      evidence: `${status} Location: ${target.href}`, remediation: "Redirect only to HTTPS URLs.", remediationSteps: ["Update the redirect rule to the https:// equivalent."], references: ["OWASP Transport Layer Security"],
    });
  }
  if (sameSiteOnly && target.host !== new URL(fromUrl).host) {
    findings.push({
      module, code: "http_out_of_scope_redirect", category: "http_security", title: "Redirect points to a different host (not followed)", severity: "info", confidence: "high",
      description: `The endpoint redirects to ${target.host}, which is outside this hostname. CyberForWhat did not follow the redirect.`,
      businessImpact: "No direct impact; review whether the external redirect is intended.", technicalImpact: "Cross-host redirect observed.", exploitability: "unknown",
      evidence: `${status} Location: ${target.href}`, remediation: "Confirm the external redirect target is intended and trusted.", remediationSteps: ["Review redirect rules."], references: [],
    });
  }
  return {
    module, check, status: findings.some((f) => f.severity !== "info") ? "finding" : findings.length ? "info" : "ok",
    summary: findings.length ? findings.map((f) => f.title).join("; ") : `Redirect target is within scope (${target.host}).`,
    findings: findings.length ? findings : undefined, details: { from: fromUrl, to: target.href, status },
  };
}
