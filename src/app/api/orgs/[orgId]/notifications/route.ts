import { all, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { NOTIFICATION_TYPES } from "@/lib/notify";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.read");
    const items = all("SELECT * FROM notifications WHERE org_id = ? AND (user_id = ? OR user_id IS NULL) ORDER BY created_at DESC LIMIT 100", orgId, ctx.user!.id);
    const prefs = all("SELECT event_type, in_app, email FROM notification_preferences WHERE org_id = ? AND user_id = ?", orgId, ctx.user!.id);
    return { notifications: items, prefs, types: NOTIFICATION_TYPES };
  });
}

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "assets.read");
    const body = (await req.json().catch(() => ({}))) as { id?: number; all?: boolean; prefs?: { event_type: string; in_app: boolean; email: boolean }[] };
    if (body.prefs) {
      for (const p of body.prefs) {
        if (!(NOTIFICATION_TYPES as readonly string[]).includes(p.event_type)) continue;
        run(
          "INSERT INTO notification_preferences (org_id, user_id, event_type, in_app, email) VALUES (?, ?, ?, ?, ?) ON CONFLICT(org_id, user_id, event_type) DO UPDATE SET in_app = excluded.in_app, email = excluded.email",
          orgId, ctx.user!.id, p.event_type, p.in_app ? 1 : 0, p.email ? 1 : 0
        );
      }
      return { ok: true };
    }
    if (body.all) {
      run("UPDATE notifications SET read_at = ? WHERE org_id = ? AND (user_id = ? OR user_id IS NULL) AND read_at IS NULL", nowIso(), orgId, ctx.user!.id);
      return { ok: true };
    }
    if (body.id) {
      run("UPDATE notifications SET read_at = ? WHERE id = ? AND org_id = ? AND (user_id = ? OR user_id IS NULL)", nowIso(), Number(body.id), orgId, ctx.user!.id);
      return { ok: true };
    }
    throw new ApiError(400, "Nothing to update.");
  });
}
