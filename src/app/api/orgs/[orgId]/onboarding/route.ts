import { get, run, nowIso, parseJson } from "@/lib/db";
import { requireOrg, withApi } from "@/lib/api";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const row = get<{ current_step: number; completed_json: string }>("SELECT current_step, completed_json FROM onboarding_progress WHERE org_id = ?", orgId);
    return { currentStep: row?.current_step ?? 1, completed: parseJson<number[]>(row?.completed_json, []) };
  });
}

export async function PUT(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "assets.read");
    const body = (await req.json().catch(() => ({}))) as { currentStep?: number; completed?: number[] };
    const step = Math.max(1, Math.min(13, Number(body.currentStep) || 1));
    const completed = Array.from(new Set((Array.isArray(body.completed) ? body.completed : []).filter((n) => Number.isInteger(n) && n >= 1 && n <= 13)));
    run("INSERT INTO onboarding_progress (org_id, current_step, completed_json, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(org_id) DO UPDATE SET current_step = excluded.current_step, completed_json = excluded.completed_json, updated_at = excluded.updated_at", orgId, step, JSON.stringify(completed), nowIso());
    return { ok: true };
  });
}
