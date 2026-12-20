import { all, get, run, nowIso, parseJson } from "./db";
import { queueEmail } from "./security";
import { fetchWithTimeout } from "./util";

export const NOTIFICATION_TYPES = [
  "scan.completed",
  "scan.failed",
  "finding.critical",
  "finding.high",
  "asset.new",
  "service.new",
  "certificate.expiring",
  "dns.changed",
  "secret.exposed",
  "remediation.overdue",
  "finding.resolved",
  "authorization.expiring",
  "header.regression",
  "asset.removed",
] as const;

export type NotificationType = (typeof NOTIFICATION_TYPES)[number];

export function notifyOrg(orgId: number, type: NotificationType, title: string, body: string, opts: { entityType?: string; entityId?: number; severity?: string; isDemo?: boolean } = {}) {
  const members = all<{ user_id: number; email: string; locale: string; name: string }>(
    `SELECT u.id AS user_id, u.email, u.locale, u.name FROM organization_memberships m JOIN users u ON u.id = m.user_id
     WHERE m.org_id = ? AND m.status = 'active'`, orgId
  );
  const now = nowIso();
  for (const m of members) {
    const pref = get<{ in_app: number; email: number }>(
      "SELECT in_app, email FROM notification_preferences WHERE org_id = ? AND user_id = ? AND event_type = ?", orgId, m.user_id, type
    );
    if (!pref || pref.in_app) {
      run(
        "INSERT INTO notifications (org_id, user_id, type, title, body, entity_type, entity_id, severity, created_at, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        orgId, m.user_id, type, title, body, opts.entityType || null, opts.entityId || null, opts.severity || "info", now, opts.isDemo ? 1 : 0
      );
    }
    if (pref && pref.email === 0) continue;
    if (m.email.endsWith("@api.local")) continue;
    queueEmail(m.email, `[CyberForWhat] ${title}`, `${body}\n\nOpen CyberForWhat to review this notification.`);
  }
  dispatchWebhook(orgId, { event: type, title, body, severity: opts.severity || "info", entityType: opts.entityType, entityId: opts.entityId, timestamp: now });
}

function dispatchWebhook(orgId: number, payload: Record<string, unknown>) {
  // Webhook delivery only when the organization configured a webhook URL and is entitled.
  const org = get<{ settings_json: string }>("SELECT settings_json FROM organizations WHERE id = ?", orgId);
  if (!org) return;
  const settings = parseJson<{ webhook_url?: string }>(org.settings_json, {});
  const url = settings.webhook_url;
  if (!url || !/^https:\/\//.test(url)) return;
  // Fire-and-forget with short timeout; failures are recorded in audit.
  fetchWithTimeout(url, { method: "POST", headers: { "content-type": "application/json", "user-agent": "CyberForWhat-Webhook/1.0" }, body: JSON.stringify({ source: "CyberForWhat", organizationId: orgId, ...payload }), timeoutMs: 5000 })
    .then((r) => {
      if (!r.ok) run("INSERT INTO audit_events (org_id, user_id, action, entity_type, entity_id, detail_json, created_at) VALUES (?, NULL, 'webhook.failed', 'webhook', NULL, ?, ?)", orgId, JSON.stringify({ status: r.status, event: payload.event }), nowIso());
    })
    .catch(() => {
      run("INSERT INTO audit_events (org_id, user_id, action, entity_type, entity_id, detail_json, created_at) VALUES (?, NULL, 'webhook.failed', 'webhook', NULL, ?, ?)", orgId, JSON.stringify({ error: "network", event: payload.event }), nowIso());
    });
}

export function unreadCount(orgId: number, userId: number): number {
  const r = get<{ c: number }>("SELECT COUNT(*) AS c FROM notifications WHERE org_id = ? AND (user_id = ? OR user_id IS NULL) AND read_at IS NULL", orgId, userId);
  return r?.c ?? 0;
}
