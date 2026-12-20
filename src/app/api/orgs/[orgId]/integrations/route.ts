import { all, get, run, nowIso, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { fetchWithTimeout } from "@/lib/util";

type Params = { params: Promise<{ orgId: string }> };

const PROVIDERS = ["webhook", "slack", "jira", "github_issues", "siem"] as const;

function providerStatus(provider: string, settings: Record<string, unknown>): { status: string; detail: string } {
  switch (provider) {
    case "webhook": return settings.webhook_url ? { status: "configured", detail: `HTTPS webhook: ${String(settings.webhook_url)}` } : { status: "not_configured", detail: "Set a webhook URL in organization settings." };
    case "slack": return process.env.SLACK_WEBHOOK_URL ? { status: "configured", detail: "SLACK_WEBHOOK_URL is set on the server." } : { status: "not_configured", detail: "Set SLACK_WEBHOOK_URL on the server to enable Slack alerts." };
    case "jira": return process.env.JIRA_BASE_URL && process.env.JIRA_EMAIL && process.env.JIRA_API_TOKEN ? { status: "configured", detail: "Jira credentials are set on the server." } : { status: "not_configured", detail: "Set JIRA_BASE_URL, JIRA_EMAIL and JIRA_API_TOKEN on the server." };
    case "github_issues": return process.env.GITHUB_TOKEN ? { status: "configured", detail: "GITHUB_TOKEN is set on the server (used for issue creation and higher API limits)." } : { status: "not_configured", detail: "Set GITHUB_TOKEN on the server to enable issue creation." };
    case "siem": return { status: "not_implemented", detail: "Direct SIEM forwarding is not implemented in this installation. Use the outbound HTTPS webhook instead." };
    default: return { status: "not_configured", detail: "" };
  }
}

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const org = get<{ settings_json: string }>("SELECT settings_json FROM organizations WHERE id = ?", orgId)!;
    const settings = parseJson<Record<string, unknown>>(org.settings_json, {});
    const rows = all<{ provider: string; status: string; config_json: string; last_check_at: string | null; last_check_result: string | null }>("SELECT provider, status, config_json, last_check_at, last_check_result FROM integrations WHERE org_id = ?", orgId);
    const integrations = PROVIDERS.map((p) => {
      const live = providerStatus(p, settings);
      const row = rows.find((r) => r.provider === p);
      return { provider: p, status: live.status, detail: live.detail, last_check_at: row?.last_check_at || null, last_check_result: row?.last_check_result || null };
    });
    return { integrations, webhook_url: settings.webhook_url || "" };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "integrations.manage");
    const body = (await req.json().catch(() => ({}))) as { provider?: string; action?: string };
    const provider = String(body.provider || "");
    if (!PROVIDERS.includes(provider as (typeof PROVIDERS)[number])) throw new ApiError(400, "Unknown provider.");
    const org = get<{ settings_json: string }>("SELECT settings_json FROM organizations WHERE id = ?", orgId)!;
    const settings = parseJson<Record<string, unknown>>(org.settings_json, {});
    const now = nowIso();
    if (body.action === "test") {
      let ok = false;
      let result = "";
      if (provider === "webhook") {
        if (!settings.webhook_url) throw new ApiError(400, "Set a webhook URL in organization settings first.");
        try {
          const res = await fetchWithTimeout(String(settings.webhook_url), { method: "POST", headers: { "content-type": "application/json", "user-agent": "CyberForWhat-Webhook/1.0" }, body: JSON.stringify({ event: "webhook.test", title: "CyberForWhat test notification", organizationId: orgId, timestamp: now }), timeoutMs: 6000 });
          ok = res.ok; result = `Webhook responded with HTTP ${res.status}.`;
        } catch (e) { result = `Webhook request failed: ${(e as { code?: string })?.code || "network error"}.`; }
      } else if (provider === "slack") {
        if (!process.env.SLACK_WEBHOOK_URL) throw new ApiError(400, "SLACK_WEBHOOK_URL is not set on the server.");
        try {
          const res = await fetchWithTimeout(process.env.SLACK_WEBHOOK_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text: `CyberForWhat test notification for organization #${orgId}` }), timeoutMs: 6000 });
          ok = res.ok; result = `Slack responded with HTTP ${res.status}.`;
        } catch (e) { result = `Slack request failed: ${(e as { code?: string })?.code || "network error"}.`; }
      } else {
        throw new ApiError(400, "This integration has no test action. It is not configured or not implemented.");
      }
      run("INSERT INTO integrations (org_id, provider, status, config_json, last_check_at, last_check_result, created_by, created_at) VALUES (?, ?, ?, '{}', ?, ?, ?, ?) ON CONFLICT(org_id, provider) DO UPDATE SET last_check_at = excluded.last_check_at, last_check_result = excluded.last_check_result", orgId, provider, ok ? "configured" : "error", now, result, ctx.user!.id, now);
      audit(orgId, ctx.user!.id, "integration.tested", "integration", provider, { ok, result }, ctx.ip);
      return { ok, message: result };
    }
    throw new ApiError(400, "Unknown action.");
  });
}
