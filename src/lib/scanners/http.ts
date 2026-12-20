import http from "node:http";
import https from "node:https";
import type { CheckResult, FindingDraft } from "../scan-types";
import { errored, ok, skipped, info } from "../scan-types";
import { analyzeHttpHeaders, redirectSecurityCheck, type HttpObservation } from "../analyzers/http";

export const SCANNER_UA = "CyberForWhat-Scanner/1.0 (authorized external exposure assessment; +https://cyberforwhat.example/scanner)";

type RawResponse = { status: number; headers: http.IncomingHttpHeaders; setCookies: string[]; bodySnippet: string };

/** HTTP(S) request pinned to an already-validated IP address (prevents DNS rebinding). Redirects are never followed here. */
export function pinnedRequest(protocol: "http:" | "https:", ip: string, hostname: string, port: number, path: string, timeoutMs = 10000): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const mod = protocol === "https:" ? https : http;
    const family = ip.includes(":") ? 6 : 4;
    const req = mod.request(
      {
        host: ip, port, path, method: "GET",
        servername: protocol === "https:" ? hostname : undefined,
        headers: { Host: port === (protocol === "https:" ? 443 : 80) ? hostname : `${hostname}:${port}`, "User-Agent": SCANNER_UA, Accept: "*/*", Connection: "close" },
        rejectUnauthorized: false,
        timeout: timeoutMs,
        lookup: (_h, _o, cb) => cb(null, ip, family),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          if (size < 65536) {
            chunks.push(c);
            size += c.length;
          } else {
            res.destroy();
          }
        });
        res.on("end", () => {
          const setCookies = typeof res.headers["set-cookie"] === "string" ? [res.headers["set-cookie"]] : res.headers["set-cookie"] || [];
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            setCookies,
            bodySnippet: Buffer.concat(chunks).toString("utf8").slice(0, 65536),
          });
        });
        res.on("error", () => {
          const setCookies = typeof res.headers["set-cookie"] === "string" ? [res.headers["set-cookie"]] : res.headers["set-cookie"] || [];
          resolve({ status: res.statusCode || 0, headers: res.headers, setCookies, bodySnippet: Buffer.concat(chunks).toString("utf8").slice(0, 65536) });
        });
      }
    );
    req.on("timeout", () => req.destroy(Object.assign(new Error("Request timed out"), { code: "ETIMEDOUT" })));
    req.on("error", (e) => reject(e));
    req.end();
  });
}

function toHeaderMap(h: http.IncomingHttpHeaders): Record<string, string | string[] | undefined> {
  const out: Record<string, string | string[] | undefined> = {};
  for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = v;
  return out;
}

function sameHostLocation(fromUrl: string, location: string): { url: string; sameHost: boolean; protocol: string } | null {
  try {
    const base = new URL(fromUrl);
    const target = new URL(location, base);
    return { url: target.href, sameHost: target.hostname.toLowerCase() === base.hostname.toLowerCase(), protocol: target.protocol };
  } catch {
    return null;
  }
}

export type HttpScanOutput = { checks: CheckResult[]; finalUrl?: string; reachable: boolean; status?: number };

export async function runHttpChecks(ip: string, hostname: string, port = 443): Promise<HttpScanOutput> {
  const checks: CheckResult[] = [];
  const startUrl = `https://${hostname}${port === 443 ? "" : `:${port}`}/`;
  let currentUrl = startUrl;
  let currentIp = ip;
  let currentPort = port;
  let protocol: "http:" | "https:" = "https:";
  const setCookiesAll: string[] = [];
  let last: RawResponse | null = null;
  let hops = 0;
  let redirectsBlocked: string | null = null;

  while (hops < 4) {
    let res: RawResponse;
    try {
      res = await pinnedRequest(protocol, currentIp, hostname, currentPort, new URL(currentUrl).pathname + new URL(currentUrl).search, 10000);
    } catch (e: unknown) {
      const err = e as { code?: string; message?: string };
      const code = err.code || "ERR";
      return {
        checks: [
          errored("http", `http_endpoint:${hostname}`, `HTTPS request to ${currentUrl} failed (${code}: ${(err.message || "").slice(0, 100)}). HTTP security analysis was not completed.`, { url: currentUrl, code }),
          skipped("http", `http_headers:${hostname}`, "HTTP security header checks skipped: endpoint not reachable over HTTPS."),
        ],
        reachable: false,
      };
    }
    last = res;
    setCookiesAll.push(...res.setCookies);
    const loc = typeof res.headers.location === "string" ? res.headers.location : null;
    if (res.status >= 300 && res.status < 400 && loc) {
      const t = sameHostLocation(currentUrl, loc);
      checks.push(redirectSecurityCheck(currentUrl, loc, res.status, true));
      if (!t) break;
      if (protocol === "https:" && t.protocol === "http:") { redirectsBlocked = `HTTPS endpoint redirected to plain HTTP (${t.url}); redirect not followed.`; break; }
      if (!t.sameHost) { redirectsBlocked = `Redirect to different host (${new URL(t.url).host}) was not followed because it is outside the verified host scope.`; break; }
      if (t.protocol === "http:") { redirectsBlocked = `Redirect to plain HTTP (${t.url}) was not followed.`; break; }
      currentUrl = t.url;
      hops++;
      continue;
    }
    break;
  }
  if (redirectsBlocked) checks.push(info("http", `redirects:${hostname}`, redirectsBlocked, { finalUrl: currentUrl }));
  if (!last) return { checks: [errored("http", `http_endpoint:${hostname}`, "No HTTP response received.")], reachable: false };

  const obs: HttpObservation = {
    url: currentUrl,
    finalUrl: currentUrl,
    status: last.status,
    headers: toHeaderMap(last.headers),
    setCookies: setCookiesAll,
    isHttps: currentUrl.startsWith("https:"),
    server: (typeof last.headers.server === "string" ? last.headers.server : null),
  };
  const finalLoc = typeof last.headers.location === "string" ? last.headers.location : null;
  if (last.status >= 300 && last.status < 400 && finalLoc) {
    // Endpoint still redirects at the last hop (cross-host or blocked): analyze the response we received.
    checks.push(info("http", `http_endpoint:${hostname}`, `Endpoint responded with ${last.status} redirect to ${finalLoc} (not followed).`, { status: last.status, location: finalLoc }));
  } else {
    checks.push(ok("http", `http_endpoint:${hostname}`, `HTTPS endpoint responded with HTTP ${last.status}.`, { status: last.status, finalUrl: currentUrl }));
  }
  const headerChecks = analyzeHttpHeaders(obs, { isWebApp: true });
  headerChecks.forEach((c) => (c.findings || []).forEach((f) => (f.assetLabel = hostname)));
  checks.push(...headerChecks);

  // Plain HTTP probe on port 80 (same hostname only, pinned to the same IP)
  if (port === 443) {
    try {
      const plain = await pinnedRequest("http:", ip, hostname, 80, "/", 7000);
      const loc = typeof plain.headers.location === "string" ? plain.headers.location : null;
      if (plain.status >= 300 && plain.status < 400 && loc) {
        const t = sameHostLocation(`http://${hostname}/`, loc);
        const toHttps = !!t && t.protocol === "https:" && t.sameHost;
        checks.push(redirectSecurityCheck(`http://${hostname}/`, loc, plain.status, true));
        if (toHttps) {
          checks.push(ok("http", `http_to_https:${hostname}`, `Plain HTTP redirects to HTTPS (${plain.status}).`, { status: plain.status, location: loc }));
        } else if (t && !t.sameHost) {
          checks.push(info("http", `http_to_https:${hostname}`, `Plain HTTP redirects to another host (${t.url}); redirect was not followed.`, { status: plain.status, location: loc }));
        } else if (t && t.protocol === "http:") {
          const f: FindingDraft = {
            code: "http_no_https_redirect", category: "http_security", title: "HTTP does not redirect to HTTPS", severity: "medium", confidence: "high",
            description: `A request to http://${hostname}/ redirects to another plain HTTP URL instead of HTTPS.`,
            businessImpact: "Users who type the domain name can be served content without encryption.", technicalImpact: "Missing HTTP to HTTPS redirect.", exploitability: "moderate",
            evidence: `GET http://${hostname}/ -> ${plain.status} Location: ${loc}`, remediation: "Redirect all HTTP traffic to the HTTPS URL with a 301 redirect.", remediationSteps: ["Configure a permanent redirect from port 80 to https://."], references: ["OWASP Transport Layer Security"],
            assetLabel: hostname,
          };
          checks.push({ module: "http", check: `http_to_https:${hostname}`, status: "finding", summary: f.title, findings: [f], details: { status: plain.status, location: loc } });
        }
      } else if (plain.status >= 200 && plain.status < 400) {
        const f: FindingDraft = {
          code: "http_no_https_redirect", category: "http_security", title: "Plain HTTP serves content without redirecting to HTTPS", severity: "medium", confidence: "high",
          description: `http://${hostname}/ responded with HTTP ${plain.status} instead of redirecting to HTTPS.`,
          businessImpact: "Users and clients can connect without encryption and may be intercepted.", technicalImpact: "No HTTP to HTTPS redirect on port 80.", exploitability: "moderate",
          evidence: `GET http://${hostname}/ -> HTTP ${plain.status}`, remediation: "Redirect all HTTP traffic on port 80 to HTTPS with a 301 redirect.", remediationSteps: ["Configure a permanent redirect on port 80 to https://."], references: ["OWASP Transport Layer Security"],
          assetLabel: hostname,
        };
        checks.push({ module: "http", check: `http_to_https:${hostname}`, status: "finding", summary: f.title, findings: [f], details: { status: plain.status } });
      }
    } catch (e: unknown) {
      const code = (e as { code?: string })?.code || "ERR";
      if (["ECONNREFUSED", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH", "ECONNRESET"].includes(code)) {
        checks.push(info("http", `http_to_https:${hostname}`, `Port 80 did not accept an HTTP connection (${code}); no plain HTTP endpoint detected.`, { code }));
      } else {
        checks.push(skipped("http", `http_to_https:${hostname}`, `Plain HTTP check could not be completed (${code}).`, { code }));
      }
    }
  }
  return { checks, finalUrl: currentUrl, reachable: true, status: last.status };
}
