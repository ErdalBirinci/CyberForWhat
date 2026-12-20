import { createEmailToken, queueEmail } from "@/lib/security";
import { rateLimit, requireUser, withApi } from "@/lib/api";

export async function POST(req: Request) {
  return withApi(async () => {
    const ctx = await requireUser(req);
    rateLimit(`resend:${ctx.user.id}`, 3, 600);
    const token = createEmailToken(ctx.user.id, "verify_email", 24 * 3600 * 1000);
    queueEmail(ctx.user.email, "Verify your CyberForWhat email", `Verification link: /verify-email?token=${token}`);
    return { ok: true, verifyUrl: process.env.CFW_EMAIL_PROVIDER ? null : `/verify-email?token=${token}`, emailDelivery: process.env.CFW_EMAIL_PROVIDER ? "queued" : "unconfigured" };
  });
}
