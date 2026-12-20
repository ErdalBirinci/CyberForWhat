import { json } from "@/lib/api";
import { get, nowIso, setting } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    get("SELECT 1 AS ok");
    return json({ ok: true, time: nowIso(), database: "ok", scanning: setting("scan_kill_switch", "0") === "1" ? "shutdown" : "operational" });
  } catch {
    return json({ ok: false, database: "error" }, 500);
  }
}
