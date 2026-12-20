import type { CheckResult } from "../scan-types";
import { errored } from "../scan-types";
import { analyzeSecurityTxt, securityTxtToCheck } from "../analyzers/securitytxt";
import { pinnedRequest } from "./http";

export type SecurityTxtOutput = { checks: CheckResult[]; readinessScore: number };

export async function runSecurityTxtChecks(ip: string, hostname: string): Promise<SecurityTxtOutput> {
  const candidates = [`/.well-known/security.txt`, `/security.txt`];
  let networkError: string | null = null;
  let anyResponse = false;
  for (const path of candidates) {
    let res;
    try {
      res = await pinnedRequest("https:", ip, hostname, 443, path, 9000);
    } catch (e: unknown) {
      const err = e as { code?: string; message?: string };
      if (!anyResponse) networkError = `HTTPS request failed (${err.code || "ERR"}).`;
      continue;
    }
    anyResponse = true;
    if (res.status >= 200 && res.status < 300) {
      const analysis = analyzeSecurityTxt({ found: true, body: res.bodySnippet, url: `https://${hostname}${path}`, status: res.status });
      const check = securityTxtToCheck(hostname, analysis);
      check.findings?.forEach((f) => (f.assetLabel = hostname));
      return { checks: [check], readinessScore: analysis.readinessScore };
    }
    // Follow one same-host HTTPS redirect manually
    if (res.status >= 300 && res.status < 400 && typeof res.headers.location === "string") {
      try {
        const t = new URL(res.headers.location, `https://${hostname}${path}`);
        if (t.protocol === "https:" && t.hostname === hostname) {
          const r2 = await pinnedRequest("https:", ip, hostname, 443, t.pathname + t.search, 9000);
          if (r2.status >= 200 && r2.status < 300) {
            const analysis = analyzeSecurityTxt({ found: true, body: r2.bodySnippet, url: t.href, status: r2.status });
            const check = securityTxtToCheck(hostname, analysis);
            check.findings?.forEach((f) => (f.assetLabel = hostname));
            return { checks: [check], readinessScore: analysis.readinessScore };
          }
        }
      } catch { /* ignore */ }
    }
  }
  if (!anyResponse) {
    return { checks: [errored("disclosure", `security_txt:${hostname}`, `security.txt check could not be completed: ${networkError || "network error"}. This is not a missing-file result.`)], readinessScore: 0 };
  }
  const analysis = analyzeSecurityTxt({ found: false });
  const check = securityTxtToCheck(hostname, analysis);
  check.findings?.forEach((f) => (f.assetLabel = hostname));
  return { checks: [check], readinessScore: 0 };
}
