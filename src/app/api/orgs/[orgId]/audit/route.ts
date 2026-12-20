import { all, parseJson } from "@/lib/db";
import { requireOrg, withApi } from "@/lib/api";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "audit.read");
    const rows = all<{ id: number; actor: string | null; actor_email: string | null; action: string; entity_type: string | null; entity_id: string | null; detail_json: string; ip: string | null; created_at: string }>(
      "SELECT a.id, u.name AS actor, u.email AS actor_email, a.action, a.entity_type, a.entity_id, a.detail_json, a.ip, a.created_at FROM audit_events a LEFT JOIN users u ON u.id = a.user_id WHERE a.org_id = ? ORDER BY a.id DESC LIMIT 200", orgId
    );
    return { events: rows.map((r) => ({ ...r, detail: parseJson(r.detail_json, {}) })) };
  });
}
