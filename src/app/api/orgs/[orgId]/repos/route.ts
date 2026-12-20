import { all, get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { parseRepoUrl } from "@/lib/scanners/secrets";
import { randomToken } from "@/lib/util";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    return { repos: all("SELECT id, provider, url, status, verify_token, verification_note, last_scanned_at, created_at, verified_at FROM repositories WHERE org_id = ? ORDER BY id DESC", orgId), entitled: orgEntitlements(orgId).secretScan };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const ent = orgEntitlements(orgId);
    if (!ent.secretScan) throw new ApiError(403, "Secret exposure detection requires the Professional or Enterprise / MSP plan.", "plan_limit");
    const org = get<{ is_demo: number }>("SELECT is_demo FROM organizations WHERE id = ?", orgId);
    if (org?.is_demo) throw new ApiError(400, "The demo organization holds fictional data. Use your own organization to register repositories.");
    const body = (await req.json().catch(() => ({}))) as { url?: string };
    const ref = parseRepoUrl(body.url || "");
    if (!ref) throw new ApiError(400, "Enter a public GitHub or GitLab repository URL, for example https://github.com/owner/repo.");
    const url = `https://${ref.provider === "github" ? "github.com" : "gitlab.com"}/${ref.owner}/${ref.repo}`;
    if (get("SELECT id FROM repositories WHERE org_id = ? AND url = ?", orgId, url)) throw new ApiError(409, "This repository is already registered.");
    const count = get<{ c: number }>("SELECT COUNT(*) AS c FROM repositories WHERE org_id = ?", orgId)?.c ?? 0;
    if (count >= ent.maxRepos) throw new ApiError(403, `The current plan allows ${ent.maxRepos} repositories.`, "plan_limit");
    const token = "cfw-" + randomToken(12);
    const r = run("INSERT INTO repositories (org_id, provider, url, status, verify_token, added_by, created_at) VALUES (?, ?, ?, 'pending', ?, ?, ?)", orgId, ref.provider, url, token, ctx.user!.id, nowIso());
    audit(orgId, ctx.user!.id, "repo.registered", "repository", r.lastInsertRowid, { url }, ctx.ip);
    return { ok: true, repo: { id: r.lastInsertRowid, url, provider: ref.provider, status: "pending", verify_token: token } };
  });
}
