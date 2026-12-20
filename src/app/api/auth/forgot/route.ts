import { get, nowIso } from "@/lib/db";
import { createEmailToken, queueEmail } from "@/lib/security";
import { ApiError, assertSameOrigin, clientIp, json, rateLimit, withApi } from "@/lib/api";
import { consumeEmailToken, hashPassword, passwordProblem } from "@/lib/security";
import { audit } from "@/lib/audit";

export async function POST(req: Request) {
  return withApi(async () => {
    assertSameOrigin(req);
    const ip = clientIp(req);
    rateLimit(`forgot:${ip}`, 10, 900);
    const body = (await req.json().catch(() => ({}))) as { email?: string; token?: string; password?: string; action?: string };

    if (body.action === "reset") {
      const pwErr = passwordProblem(body.password || "");
      if (pwErr) throw new ApiError(400, pwErr);
      const userId = consumeEmailToken(body.token || "", "reset_password");
      if (!userId) throw new ApiError(400, "This reset link is invalid or has expired.");
      const { run } = await import("@/lib/db");
      run("UPDATE users SET password_hash = ? WHERE id = ?", hashPassword(body.password!), userId);
      run("DELETE FROM sessions WHERE user_id = ?", userId);
      audit(null, userId, "user.password_reset", "user", userId, {}, ip);
      return json({ ok: true });
    }

    const email = (body.email || "").trim().toLowerCase();
    const user = get<{ id: number }>("SELECT id FROM users WHERE email = ?", email);
    let resetUrl: string | null = null;
    if (user) {
      const token = createEmailToken(user.id, "reset_password", 30 * 60000);
      queueEmail(email, "Reset your CyberForWhat password", `Reset link (valid 30 minutes): /reset-password?token=${token}`);
      if (!process.env.CFW_EMAIL_PROVIDER) resetUrl = `/reset-password?token=${token}`;
      audit(null, user.id, "user.password_reset_requested", "user", user.id, {}, ip);
    }
    return json({ ok: true, message: "If the account exists, a reset link has been sent. When email delivery is not configured, the link is shown here directly.", resetUrl, emailDelivery: process.env.CFW_EMAIL_PROVIDER ? "queued" : "unconfigured" });
  });
}
