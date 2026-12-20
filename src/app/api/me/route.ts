import { all, get } from "@/lib/db";
import { getAuth, json, requireUser, withApi } from "@/lib/api";

export async function GET(req: Request) {
  return withApi(async () => {
    const ctx = await getAuth(req);
    if (!ctx.user || ctx.via !== "session") return json({ user: null, orgs: [] });
    const orgs = all<{ id: number; name: string; role: string; is_demo: number; suspended_at: string | null; default_locale: string; plan_id: string | null }>(
      `SELECT o.id, o.name, m.role, o.is_demo, o.suspended_at, o.default_locale, s.plan_id FROM organization_memberships m
       JOIN organizations o ON o.id = m.org_id LEFT JOIN subscriptions s ON s.org_id = o.id
       WHERE m.user_id = ? AND m.status = 'active' ORDER BY o.name`, ctx.user.id
    );
    return { user: { id: ctx.user.id, email: ctx.user.email, name: ctx.user.name, locale: ctx.user.locale, email_verified: !!ctx.user.email_verified_at, mfa_enabled: !!ctx.user.mfa_enabled, is_platform_admin: !!ctx.user.is_platform_admin }, orgs };
  });
}

export async function PATCH(req: Request) {
  return withApi(async () => {
    const ctx = await requireUser(req);
    const body = (await req.json().catch(() => ({}))) as { name?: string; locale?: string };
    const { run } = await import("@/lib/db");
    if (body.name && body.name.trim().length >= 2) run("UPDATE users SET name = ? WHERE id = ?", body.name.trim(), ctx.user.id);
    if (body.locale) {
      const { normalizeLocale } = await import("@/i18n");
      run("UPDATE users SET locale = ? WHERE id = ?", normalizeLocale(body.locale), ctx.user.id);
    }
    return { ok: true };
  });
}

export async function POST(req: Request) {
  // Actions: mfa_setup, mfa_enable, mfa_disable, revoke_sessions, change_password
  return withApi(async () => {
    const ctx = await requireUser(req);
    const sec = await import("@/lib/security");
    const { run, get: dbGet } = await import("@/lib/db");
    const body = (await req.json().catch(() => ({}))) as { action?: string; code?: string; password?: string; newPassword?: string };
    const u = dbGet<{ password_hash: string; mfa_secret: string | null; mfa_enabled: number }>("SELECT password_hash, mfa_secret, mfa_enabled FROM users WHERE id = ?", ctx.user.id)!;
    if (body.action === "mfa_setup") {
      if (u.mfa_enabled) return { ok: false, message: "MFA is already enabled." };
      const secret = sec.generateTotpSecret();
      run("UPDATE users SET mfa_secret = ? WHERE id = ?", secret, ctx.user.id);
      return { ok: true, secret, otpauth: sec.otpauthUri(ctx.user.email, secret) };
    }
    if (body.action === "mfa_enable") {
      if (!u.mfa_secret) return { ok: false, message: "Start MFA setup first." };
      if (!sec.verifyTotp(u.mfa_secret, body.code || "")) return { ok: false, message: "Invalid code. Check your authenticator app and try again." };
      run("UPDATE users SET mfa_enabled = 1 WHERE id = ?", ctx.user.id);
      return { ok: true, message: "MFA enabled." };
    }
    if (body.action === "mfa_disable") {
      if (!sec.verifyPassword(body.password || "", u.password_hash)) return { ok: false, message: "Password is incorrect." };
      if (u.mfa_enabled && u.mfa_secret && !sec.verifyTotp(u.mfa_secret, body.code || "")) return { ok: false, message: "Invalid authentication code." };
      run("UPDATE users SET mfa_enabled = 0, mfa_secret = NULL WHERE id = ?", ctx.user.id);
      return { ok: true, message: "MFA disabled." };
    }
    if (body.action === "revoke_sessions") {
      const cookieHeader = req.headers.get("cookie") || "";
      const m = cookieHeader.match(new RegExp(`${sec.SESSION_COOKIE}=([^;]+)`));
      const currentHash = m ? sec.sha256(decodeURIComponent(m[1])) : "";
      run("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", ctx.user.id, currentHash);
      return { ok: true, message: "Other sessions signed out." };
    }
    if (body.action === "change_password") {
      if (!sec.verifyPassword(body.password || "", u.password_hash)) return { ok: false, message: "Current password is incorrect." };
      const err = sec.passwordProblem(body.newPassword || "");
      if (err) return { ok: false, message: err };
      run("UPDATE users SET password_hash = ? WHERE id = ?", sec.hashPassword(body.newPassword!), ctx.user.id);
      const auditMod = await import("@/lib/audit");
      auditMod.audit(null, ctx.user.id, "user.password_changed", "user", ctx.user.id);
      return { ok: true, message: "Password changed." };
    }
    return { ok: false, message: "Unknown action." };
  });
}
