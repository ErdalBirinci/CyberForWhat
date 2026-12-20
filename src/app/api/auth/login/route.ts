import { NextResponse } from "next/server";
import { get, run, nowIso } from "@/lib/db";
import { verifyPassword, createSession, SESSION_COOKIE, verifyTotp } from "@/lib/security";
import { ApiError, assertSameOrigin, clientIp, rateLimit, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";

export async function POST(req: Request) {
  return withApi(async () => {
    assertSameOrigin(req);
    const ip = clientIp(req);
    rateLimit(`login:${ip}`, 20, 300);
    const body = (await req.json().catch(() => ({}))) as { email?: string; password?: string; code?: string };
    const email = (body.email || "").trim().toLowerCase();
    const user = get<{ id: number; email: string; password_hash: string; name: string; locale: string; mfa_enabled: number; mfa_secret: string | null; failed_attempts: number; locked_until: string | null }>(
      "SELECT id, email, password_hash, name, locale, mfa_enabled, mfa_secret, failed_attempts, locked_until FROM users WHERE email = ?", email
    );
    if (!user) throw new ApiError(401, "Invalid email or password.");
    if (user.locked_until && Date.parse(user.locked_until) > Date.now()) throw new ApiError(423, "Account temporarily locked after failed attempts. Try again later.");
    if (!verifyPassword(body.password || "", user.password_hash)) {
      const attempts = user.failed_attempts + 1;
      const lock = attempts >= 5 ? new Date(Date.now() + 15 * 60000).toISOString() : null;
      run("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?", lock ? 0 : attempts, lock, user.id);
      audit(null, user.id, "user.login_failed", "user", user.id, { attempts }, ip);
      throw new ApiError(401, lock ? "Invalid email or password. Account locked for 15 minutes." : "Invalid email or password.");
    }
    if (user.mfa_enabled) {
      if (!body.code) return NextResponse.json({ mfaRequired: true });
      if (!user.mfa_secret || !verifyTotp(user.mfa_secret, body.code)) throw new ApiError(401, "Invalid authentication code.");
    }
    run("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?", nowIso(), user.id);
    // Attach pending invitations now that email is confirmed by password login
    run("UPDATE organization_memberships SET user_id = ?, status = 'active' WHERE invited_email = ? AND user_id IS NULL AND status = 'invited'", user.id, user.email);
    const session = createSession(user.id, ip, req.headers.get("user-agent") || "");
    audit(null, user.id, "user.login", "user", user.id, { mfa: !!user.mfa_enabled }, ip);
    const res = NextResponse.json({ ok: true });
    res.cookies.set(SESSION_COOKIE, session.token, { httpOnly: true, sameSite: "lax", secure: req.headers.get("x-forwarded-proto") === "https" || req.url.startsWith("https://"), path: "/", expires: new Date(session.expiresAt) });
    res.cookies.set("cfw_locale", user.locale, { sameSite: "lax", path: "/", maxAge: 31536000 });
    return res;
  });
}
