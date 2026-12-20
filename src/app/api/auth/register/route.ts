import { NextResponse } from "next/server";
import { get, run, nowIso, tx } from "@/lib/db";
import { hashPassword, passwordProblem, createSession, SESSION_COOKIE, createEmailToken, queueEmail, sha256 } from "@/lib/security";
import { ApiError, assertSameOrigin, clientIp, json, rateLimit, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { setOrgPlan } from "@/lib/plans";
import { normalizeLocale } from "@/i18n";

function isSecureReq(req: Request) {
  return req.headers.get("x-forwarded-proto") === "https" || req.url.startsWith("https://");
}

export async function POST(req: Request) {
  return withApi(async () => {
    assertSameOrigin(req);
    const ip = clientIp(req);
    rateLimit(`register:${ip}`, 10, 3600);
    const body = (await req.json().catch(() => ({}))) as { email?: string; password?: string; name?: string; orgName?: string; locale?: string };
    const email = (body.email || "").trim().toLowerCase();
    const name = (body.name || "").trim();
    const orgName = (body.orgName || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ApiError(400, "Enter a valid email address.");
    if (name.length < 2) throw new ApiError(400, "Enter your full name.");
    if (orgName.length < 2) throw new ApiError(400, "Enter your organization name.");
    const pwErr = passwordProblem(body.password || "");
    if (pwErr) throw new ApiError(400, pwErr);
    if (get("SELECT id FROM users WHERE email = ?", email)) throw new ApiError(409, "An account with this email already exists.");
    const locale = normalizeLocale(body.locale);
    const now = nowIso();
    const result = tx(() => {
      const u = run("INSERT INTO users (email, password_hash, name, locale, created_at) VALUES (?, ?, ?, ?, ?)", email, hashPassword(body.password!), name, locale, now);
      const userId = u.lastInsertRowid;
      // Attach pending invitations addressed to this email address.
      run("UPDATE organization_memberships SET user_id = ?, status = 'active' WHERE invited_email = ? AND user_id IS NULL AND status = 'invited'", userId, email);
      const o = run("INSERT INTO organizations (name, default_locale, created_at) VALUES (?, ?, ?)", orgName, locale, now);
      const orgId = o.lastInsertRowid;
      run("INSERT INTO organization_memberships (org_id, user_id, role, status, created_at) VALUES (?, ?, 'owner', 'active', ?)", orgId, userId, now);
      setOrgPlan(orgId, "starter");
      run("INSERT INTO onboarding_progress (org_id, current_step, completed_json, updated_at) VALUES (?, 3, ?, ?)", orgId, JSON.stringify([1, 2, 3]), now);
      return { userId, orgId };
    });
    const token = createEmailToken(result.userId, "verify_email", 24 * 3600 * 1000);
    queueEmail(email, "Verify your CyberForWhat email", `Verification link: /verify-email?token=${token}`);
    const session = createSession(result.userId, ip, req.headers.get("user-agent") || "");
    audit(result.orgId, result.userId, "user.registered", "user", result.userId, { orgId: result.orgId }, ip);
    audit(result.orgId, result.userId, "org.created", "organization", result.orgId, {}, ip);
    const res = NextResponse.json({ ok: true, orgId: result.orgId, verifyUrl: process.env.CFW_EMAIL_PROVIDER ? null : `/verify-email?token=${token}`, emailDelivery: process.env.CFW_EMAIL_PROVIDER ? "queued" : "unconfigured" });
    res.cookies.set(SESSION_COOKIE, session.token, { httpOnly: true, sameSite: "lax", secure: isSecureReq(req), path: "/", expires: new Date(session.expiresAt) });
    res.cookies.set("cfw_locale", locale, { sameSite: "lax", path: "/", maxAge: 31536000 });
    return res;
  });
}
