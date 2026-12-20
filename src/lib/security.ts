import crypto from "node:crypto";
import { all, get, run, nowIso } from "./db";

const SCRYPT_N = 16384;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: SCRYPT_N, r: 8, p: 1 });
  return `s1$${salt.toString("hex")}$${hash.toString("hex")}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [ver, saltHex, hashHex] = stored.split("$");
    if (ver !== "s1") return false;
    const salt = Buffer.from(saltHex, "hex");
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(password, salt, expected.length, { N: SCRYPT_N, r: 8, p: 1 });
    return crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

export function sha256(s: string): string {
  return crypto.createHash("sha256").update(s).digest("hex");
}

export function passwordProblem(pw: string): string | null {
  if (typeof pw !== "string" || pw.length < 10) return "Password must be at least 10 characters long.";
  if (pw.length > 200) return "Password is too long.";
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw)) return "Password must contain upper case, lower case and a number.";
  return null;
}

// ---------- TOTP (RFC 6238) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string): Buffer {
  const clean = s.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function totpCode(secret: string, timeStep: number): string {
  const key = base32Decode(secret);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(timeStep));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(code % 1000000).padStart(6, "0");
}

export function verifyTotp(secret: string, code: string, nowMs = Date.now()): boolean {
  const step = Math.floor(nowMs / 30000);
  const c = String(code).replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return false;
  for (const d of [-1, 0, 1]) {
    const expected = totpCode(secret, step + d);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(c))) return true;
  }
  return false;
}

export function otpauthUri(email: string, secret: string): string {
  return `otpauth://totp/CyberForWhat:${encodeURIComponent(email)}?secret=${secret}&issuer=CyberForWhat&algorithm=SHA1&digits=6&period=30`;
}

// ---------- Sessions ----------
export const SESSION_COOKIE = "cfw_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 12;

export function createSession(userId: number, ip: string, userAgent: string, mfaOk = true): { token: string; expiresAt: string } {
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  run(
    "INSERT INTO sessions (user_id, token_hash, expires_at, created_at, ip, user_agent, mfa_ok) VALUES (?, ?, ?, ?, ?, ?, ?)",
    userId,
    sha256(token),
    expiresAt,
    nowIso(),
    ip,
    (userAgent || "").slice(0, 200),
    mfaOk ? 1 : 0
  );
  return { token, expiresAt };
}

export function getSessionUser(token: string | undefined) {
  if (!token) return null;
  const row = get<{ id: number; user_id: number; expires_at: string; mfa_ok: number }>(
    "SELECT id, user_id, expires_at, mfa_ok FROM sessions WHERE token_hash = ?",
    sha256(token)
  );
  if (!row) return null;
  if (Date.parse(row.expires_at) < Date.now()) {
    run("DELETE FROM sessions WHERE id = ?", row.id);
    return null;
  }
  const user = get<{
    id: number; email: string; name: string; locale: string; is_platform_admin: number;
    email_verified_at: string | null; mfa_enabled: number;
  }>("SELECT id, email, name, locale, is_platform_admin, email_verified_at, mfa_enabled FROM users WHERE id = ?", row.user_id);
  if (!user) return null;
  return { sessionId: row.id, ...user };
}

export function destroySession(token: string | undefined) {
  if (token) run("DELETE FROM sessions WHERE token_hash = ?", sha256(token));
}

export function listSessions(userId: number) {
  return all("SELECT id, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC", userId, nowIso());
}

// ---------- Email verification / password reset tokens ----------
export function createEmailToken(userId: number, type: "verify_email" | "reset_password", ttlMs: number): string {
  const token = crypto.randomBytes(24).toString("hex");
  run("INSERT INTO email_tokens (user_id, type, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)", userId, type, sha256(token), new Date(Date.now() + ttlMs).toISOString(), nowIso());
  return token;
}

export function consumeEmailToken(token: string, type: string): number | null {
  const row = get<{ id: number; user_id: number; expires_at: string; used_at: string | null }>(
    "SELECT id, user_id, expires_at, used_at FROM email_tokens WHERE token_hash = ? AND type = ?",
    sha256(token),
    type
  );
  if (!row || row.used_at || Date.parse(row.expires_at) < Date.now()) return null;
  run("UPDATE email_tokens SET used_at = ? WHERE id = ?", nowIso(), row.id);
  return row.user_id;
}

export function queueEmail(to: string, subject: string, body: string) {
  // No SMTP provider is configured by default. Emails are queued in the outbox and clearly
  // reported as "not delivered" until an email provider is configured by an administrator.
  const status = process.env.CFW_EMAIL_PROVIDER ? "queued" : "unconfigured";
  run("INSERT INTO outbox_emails (to_email, subject, body, status, created_at) VALUES (?, ?, ?, ?, ?)", to, subject, body, status, nowIso());
}
