import { get, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { orgEntitlements } from "@/lib/plans";
import { runAssistant, type AiAction } from "@/lib/assistant";

type Params = { params: Promise<{ orgId: string }> };

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "findings.read");
    const org = get<{ settings_json: string; default_locale: string }>("SELECT settings_json, default_locale FROM organizations WHERE id = ?", orgId)!;
    const settings = parseJson<Record<string, unknown>>(org.settings_json, {});
    if (settings.ai_enabled === false) throw new ApiError(403, "AI processing is disabled for this organization. An owner or administrator can enable it in Settings → AI.");
    const ent = orgEntitlements(orgId);
    if (!ent.ai) throw new ApiError(403, "AI-assisted analysis requires the Professional or Enterprise / MSP plan.", "plan_limit");
    const body = (await req.json().catch(() => ({}))) as { action?: string; locale?: string };
    const action = (["summary", "prioritize", "ticket", "dns", "changes"].includes(body.action || "") ? body.action : "summary") as AiAction;
    const locale = body.locale || org.default_locale || ctx.user!.locale || "en";
    const result = await runAssistant(orgId, action, locale, true);
    audit(orgId, ctx.user!.id, "ai.analysis", "organization", orgId, { action, source: result.source }, ctx.ip);
    return { ok: true, ...result };
  });
}
