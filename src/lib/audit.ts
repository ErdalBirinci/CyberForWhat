import { run, nowIso } from "./db";

export function audit(
  orgId: number | null,
  userId: number | null,
  action: string,
  entityType: string | null = null,
  entityId: string | number | null = null,
  detail: Record<string, unknown> = {},
  ip: string | null = null
) {
  try {
    run(
      "INSERT INTO audit_events (org_id, user_id, action, entity_type, entity_id, detail_json, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      orgId,
      userId,
      action,
      entityType,
      entityId === null ? null : String(entityId),
      JSON.stringify(detail),
      ip,
      nowIso()
    );
  } catch {
    // Audit failures must never crash the request path, but they are surfaced by tests.
  }
}
