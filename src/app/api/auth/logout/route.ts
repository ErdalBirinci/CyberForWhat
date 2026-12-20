import { NextResponse } from "next/server";
import { destroySession, SESSION_COOKIE } from "@/lib/security";
import { assertSameOrigin, withApi } from "@/lib/api";

export async function POST(req: Request) {
  return withApi(async () => {
    assertSameOrigin(req);
    const cookieHeader = req.headers.get("cookie") || "";
    const m = cookieHeader.match(new RegExp(`${SESSION_COOKIE}=([^;]+)`));
    if (m) destroySession(decodeURIComponent(m[1]));
    const res = NextResponse.json({ ok: true });
    res.cookies.set(SESSION_COOKIE, "", { httpOnly: true, sameSite: "lax", path: "/", maxAge: 0 });
    return res;
  });
}
