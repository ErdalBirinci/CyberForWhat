import { run, nowIso } from "@/lib/db";
import { consumeEmailToken } from "@/lib/security";
import { ApiError, assertSameOrigin, json, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";

export async function POST(req: Request) {
  return withApi(async () => {
    assertSameOrigin(req);
    const body = (await req.json().catch(() => ({}))) as { token?: string };
    const userId = consumeEmailToken(body.token || "", "verify_email");
    if (!userId) throw new ApiError(400, "This verification link is invalid or has expired.");
    run("UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?", nowIso(), userId);
    audit(null, userId, "user.email_verified", "user", userId);
    return json({ ok: true });
  });
}
