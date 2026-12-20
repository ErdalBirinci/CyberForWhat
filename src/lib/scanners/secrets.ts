import type { CheckResult, FindingDraft } from "../scan-types";
import { ok, info, unavailable, errored } from "../scan-types";
import { scanTextForSecrets, shouldSkipFile, isProbablyBinary } from "../analyzers/secrets";
import { fetchWithTimeout } from "../util";

export const MAX_FILES_PER_REPO = 250;
export const MAX_FILE_BYTES = 200_000;

export type RepoRef = { provider: "github" | "gitlab"; owner: string; repo: string };

export function parseRepoUrl(url: string): RepoRef | null {
  try {
    const u = new URL(url.trim());
    if (u.protocol !== "https:") return null;
    if (u.hostname === "github.com") {
      const parts = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
      if (parts.length < 2) return null;
      return { provider: "github", owner: parts[0], repo: parts[1].replace(/\.git$/, "") };
    }
    if (u.hostname === "gitlab.com") {
      const parts = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
      if (parts.length < 2) return null;
      return { provider: "gitlab", owner: parts.slice(0, -1).join("/"), repo: parts[parts.length - 1].replace(/\.git$/, "") };
    }
    return null;
  } catch {
    return null;
  }
}

function ghHeaders(): Record<string, string> {
  const h: Record<string, string> = { accept: "application/vnd.github+json", "user-agent": "CyberForWhat-SecretScan/1.0", "x-github-api-version": "2022-11-28" };
  if (process.env.GITHUB_TOKEN) h.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return h;
}

async function fetchText(url: string, headers: Record<string, string> = {}, timeoutMs = 15000): Promise<{ status: number; text: string }> {
  const res = await fetchWithTimeout(url, { headers, timeoutMs });
  const text = res.ok ? (await res.text()).slice(0, MAX_FILE_BYTES + 1) : "";
  return { status: res.status, text };
}

/** Verify repository ownership by checking a challenge file in the public repository. */
export async function verifyRepoOwnership(ref: RepoRef, token: string): Promise<{ ok: boolean; note: string }> {
  const file = ".cyberforwhat-verify";
  try {
    if (ref.provider === "github") {
      const r = await fetchText(`https://raw.githubusercontent.com/${ref.owner}/${ref.repo}/HEAD/${file}`);
      if (r.status === 200) {
        if (r.text.includes(`cfw-verify=${token}`)) return { ok: true, note: "Challenge file matched." };
        return { ok: false, note: "Challenge file found but the token does not match." };
      }
      if (r.status === 404) return { ok: false, note: `File ${file} not found at the repository root (HTTP 404).` };
      return { ok: false, note: `Could not read challenge file (HTTP ${r.status}).` };
    }
    const enc = encodeURIComponent(`${ref.owner}/${ref.repo}`);
    const r = await fetchText(`https://gitlab.com/${ref.owner}/${ref.repo}/-/raw/HEAD/${file}`);
    if (r.status === 200) {
      if (r.text.includes(`cfw-verify=${token}`)) return { ok: true, note: "Challenge file matched." };
      return { ok: false, note: "Challenge file found but the token does not match." };
    }
    return { ok: false, note: `File ${file} not found in the repository (HTTP ${r.status}).` };
  } catch (e: unknown) {
    return { ok: false, note: `Repository could not be reached: ${(e as { code?: string })?.code || "network error"}.` };
  }
}

type RepoFile = { path: string; size: number };

async function listGithubFiles(ref: RepoRef): Promise<{ files?: RepoFile[]; sha?: string; error?: string; rateLimited?: boolean }> {
  try {
    const repoInfo = await fetchWithTimeout(`https://api.github.com/repos/${ref.owner}/${ref.repo}`, { headers: ghHeaders(), timeoutMs: 15000 });
    if (repoInfo.status === 403 || repoInfo.status === 429) return { error: `GitHub API rate limit or access restriction (HTTP ${repoInfo.status}). Set GITHUB_TOKEN on the server to raise the limit.`, rateLimited: true };
    if (!repoInfo.ok) return { error: `Repository not found or not public (HTTP ${repoInfo.status}).` };
    const info = (await repoInfo.json()) as { default_branch?: string };
    const branch = info.default_branch || "HEAD";
    const treeRes = await fetchWithTimeout(`https://api.github.com/repos/${ref.owner}/${ref.repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`, { headers: ghHeaders(), timeoutMs: 20000 });
    if (treeRes.status === 403 || treeRes.status === 429) return { error: `GitHub API rate limit reached while reading the file tree (HTTP ${treeRes.status}).`, rateLimited: true };
    if (!treeRes.ok) return { error: `Could not read repository tree (HTTP ${treeRes.status}).` };
    const tree = (await treeRes.json()) as { tree?: { path: string; type: string; size?: number }[]; sha?: string };
    const files = (tree.tree || [])
      .filter((t) => t.type === "blob" && (t.size ?? 0) <= MAX_FILE_BYTES && !shouldSkipFile(t.path))
      .sort((a, b) => (a.size ?? 0) - (b.size ?? 0))
      .slice(0, MAX_FILES_PER_REPO)
      .map((t) => ({ path: t.path, size: t.size ?? 0 }));
    return { files, sha: tree.sha };
  } catch (e: unknown) {
    return { error: `GitHub API could not be reached: ${(e as { code?: string })?.code || "network error"}.` };
  }
}

async function listGitlabFiles(ref: RepoRef): Promise<{ files?: RepoFile[]; error?: string }> {
  try {
    const enc = encodeURIComponent(`${ref.owner}/${ref.repo}`);
    const proj = await fetchWithTimeout(`https://gitlab.com/api/v4/projects/${enc}`, { headers: { "user-agent": "CyberForWhat-SecretScan/1.0" }, timeoutMs: 15000 });
    if (!proj.ok) return { error: `GitLab project not found or not public (HTTP ${proj.status}).` };
    const info = (await proj.json()) as { default_branch?: string };
    const branch = info.default_branch || "main";
    const treeRes = await fetchWithTimeout(`https://gitlab.com/api/v4/projects/${enc}/repository/tree?recursive=true&per_page=100&ref=${encodeURIComponent(branch)}`, { headers: { "user-agent": "CyberForWhat-SecretScan/1.0" }, timeoutMs: 20000 });
    if (!treeRes.ok) return { error: `Could not read GitLab repository tree (HTTP ${treeRes.status}).` };
    const items = (await treeRes.json()) as { path: string; type: string }[];
    const files = items.filter((t) => t.type === "blob" && !shouldSkipFile(t.path)).slice(0, MAX_FILES_PER_REPO).map((t) => ({ path: t.path, size: 0 }));
    return { files };
  } catch (e: unknown) {
    return { error: `GitLab API could not be reached: ${(e as { code?: string })?.code || "network error"}.` };
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Scan a verified, organization-owned PUBLIC repository for exposed secrets.
 * Only public content is read. Detected secrets are masked and never stored in full.
 */
export async function scanRepository(ref: RepoRef, repoUrl: string): Promise<{ checks: CheckResult[]; filesScanned: number }> {
  const checks: CheckResult[] = [];
  const listing = ref.provider === "github" ? await listGithubFiles(ref) : await listGitlabFiles(ref);
  if (listing.error || !listing.files) {
    checks.push(unavailable("secrets", `repo:${repoUrl}`, listing.error || "Repository listing unavailable."));
    return { checks, filesScanned: 0 };
  }
  const files = listing.files;
  if (!files.length) {
    checks.push(info("secrets", `repo:${repoUrl}`, "Repository contains no scannable text files within the size limit."));
    return { checks, filesScanned: 0 };
  }
  const commitRef = "sha" in listing && listing.sha ? String(listing.sha).slice(0, 12) : "HEAD";
  const findings: FindingDraft[] = [];
  let scanned = 0;
  let fetchErrors = 0;
  for (const file of files) {
    let content = "";
    try {
      if (ref.provider === "github") {
        const r = await fetchText(`https://raw.githubusercontent.com/${ref.owner}/${ref.repo}/${commitRef}/${file.path.split("/").map(encodeURIComponent).join("/")}`, { "user-agent": "CyberForWhat-SecretScan/1.0" });
        if (r.status !== 200) { fetchErrors++; continue; }
        content = r.text;
      } else {
        const r = await fetchText(`https://gitlab.com/${ref.owner}/${ref.repo}/-/raw/HEAD/${file.path.split("/").map(encodeURIComponent).join("/")}`, { "user-agent": "CyberForWhat-SecretScan/1.0" });
        if (r.status !== 200) { fetchErrors++; continue; }
        content = r.text;
      }
    } catch {
      fetchErrors++;
      continue;
    }
    await sleep(20);
    if (!content || isProbablyBinary(content)) continue;
    scanned++;
    const detections = scanTextForSecrets(content);
    for (const d of detections) {
      findings.push({
        module: "secrets",
        code: `secret:${d.ruleId}:${d.fingerprint}`,
        category: "secret_exposure",
        title: `Potential ${d.label.toLowerCase()} exposed in public repository ${ref.owner}/${ref.repo}`,
        severity: d.severity,
        confidence: d.confidence,
        description: `A value matching the pattern for ${d.label} (${d.provider}) was detected in the public file ${file.path} at line ${d.line}. The value is masked in this report and was not tested or used.`,
        businessImpact: "Anyone can read this repository. If the value is a live credential, it can be used by an attacker to access the associated service. Treat it as compromised until rotation is confirmed.",
        technicalImpact: `Hard-coded ${d.category.replace(/_/g, " ")} in public source code. Entropy score ${d.entropy}.`,
        exploitability: d.severity === "critical" || d.severity === "high" ? "easy" : "moderate",
        evidence: JSON.stringify({ repository: repoUrl, file: file.path, line: d.line, commit: commitRef, maskedValue: d.masked, fingerprint: d.fingerprint, entropy: d.entropy, rule: d.ruleId }),
        remediation: d.remediation,
        remediationSteps: ["Revoke or rotate the credential at the provider first.", "Remove the value from the repository and from its git history.", "Add the file or pattern to pre-commit secret scanning.", "Store the new credential in a secret manager or CI secret store."],
        references: ["CWE-798", "OWASP A07:2021 Identification and Authentication Failures"],
        assetLabel: `${repoUrl}#${file.path}`,
        details: { repository: repoUrl, file: file.path, line: d.line, commit: commitRef, maskedValue: d.masked, fingerprint: d.fingerprint, rule: d.ruleId },
      });
    }
  }
  const nonInfo = findings;
  checks.push({
    module: "secrets", check: `repo:${repoUrl}`,
    status: nonInfo.length ? "finding" : "ok",
    summary: nonInfo.length ? `${nonInfo.length} potential secret(s) detected in ${scanned} scanned file(s) of ${files.length} listed files (commit ${commitRef}).` : `No secret patterns detected in ${scanned} scanned file(s) (commit ${commitRef}).`,
    findings: nonInfo.length ? nonInfo : undefined,
    details: { repository: repoUrl, filesListed: files.length, filesScanned: scanned, fetchErrors, commit: commitRef },
  });
  if (fetchErrors > 0) {
    checks.push(info("secrets", `repo_partial:${repoUrl}`, `${fetchErrors} file(s) could not be retrieved and were not scanned.`));
  }
  return { checks, filesScanned: scanned };
}
