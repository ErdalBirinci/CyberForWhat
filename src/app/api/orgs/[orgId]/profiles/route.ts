import { all, parseJson } from "@/lib/db";
import { requireOrg, withApi } from "@/lib/api";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "scans.read");
    const rows = all<{ id: number; name: string; description: string | null; modules_json: string; port_profile: string | null; is_system: number }>("SELECT id, name, description, modules_json, port_profile, is_system FROM scan_profiles WHERE org_id IS NULL OR org_id = ? ORDER BY is_system DESC, id ASC", orgId);
    return { profiles: rows.map((r) => ({ ...r, modules: parseJson<string[]>(r.modules_json, []) })) };
  });
}
