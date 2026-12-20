import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "assets.write");
    const id = Number(p.id);
    const asset = get<{ id: number; asset_type: string; hostname: string | null; ip: string | null; ownership_status: string }>("SELECT id, asset_type, hostname, ip, ownership_status FROM assets WHERE id = ? AND org_id = ?", id, orgId);
    if (!asset) throw new ApiError(404, "Asset not found.");
    const body = (await req.json().catch(() => ({}))) as { ownership_status?: string; scope_status?: string; business_criticality?: string; notes?: string };
    const sets: string[] = [];
    const vals: unknown[] = [];

    if (body.ownership_status) {
      // Approving a domain/subdomain or IP asset requires the verification permission.
      if (!ctx.can("targets.verify") && ctx.role !== "owner") throw new ApiError(403, "Approving assets requires the targets.verify permission.");
      const next = body.ownership_status;
      if (asset.asset_type === "ip") {
        throw new ApiError(400, "IP assets are verified through Authorized IP ranges, not directly.");
      }
      if (asset.asset_type === "service") throw new ApiError(400, "Service ownership follows its IP authorization.");
      if (!["verified", "pending", "out_of_scope", "rejected", "historical"].includes(next)) throw new ApiError(400, "Invalid ownership status.");
      if (next === "verified" && !asset.hostname) throw new ApiError(400, "Asset has no hostname.");
      if (next === "verified") {
        // The parent root domain must have a current verified domain record.
        const domains = (await import("@/lib/db")).all<{ domain: string; expires_at: string | null }>("SELECT domain, expires_at FROM verified_domains WHERE org_id = ? AND status = 'verified'", orgId);
        const host = (asset.hostname || "").toLowerCase();
        const okDomain = domains.some((d) => (host === d.domain || host.endsWith("." + d.domain)) && (!d.expires_at || Date.parse(d.expires_at) > Date.now()));
        if (!okDomain) throw new ApiError(400, "Root domain ownership must be verified (and not expired) before this asset can be approved for scanning.");
      }
      sets.push("ownership_status = ?", "updated_at = ?");
      vals.push(next, nowIso());
      if (["rejected", "out_of_scope"].includes(next)) { sets.push("scope_status = ?"); vals.push("out_of_scope"); }
      if (next === "verified") { sets.push("scope_status = ?"); vals.push("in_scope"); }
      audit(orgId, ctx.user!.id, `asset.ownership.${next}`, "asset", id, { hostname: asset.hostname, previous: asset.ownership_status }, ctx.ip);
    }
    if (body.scope_status && ["in_scope", "out_of_scope"].includes(body.scope_status)) {
      if (body.scope_status === "in_scope" && asset.ownership_status !== "verified") throw new ApiError(400, "Only verified assets can be in scope.");
      sets.push("scope_status = ?", "updated_at = ?"); vals.push(body.scope_status, nowIso());
      audit(orgId, ctx.user!.id, "asset.scope.changed", "asset", id, { scope: body.scope_status }, ctx.ip);
    }
    if (body.business_criticality && ["low", "medium", "high", "critical"].includes(body.business_criticality)) {
      sets.push("business_criticality = ?", "updated_at = ?"); vals.push(body.business_criticality, nowIso());
      audit(orgId, ctx.user!.id, "asset.criticality.changed", "asset", id, { criticality: body.business_criticality }, ctx.ip);
    }
    if (typeof body.notes === "string") { sets.push("notes = ?", "updated_at = ?"); vals.push(body.notes.slice(0, 500), nowIso()); }
    if (!sets.length) return { ok: true };
    vals.push(id, orgId);
    run(`UPDATE assets SET ${sets.join(", ")} WHERE id = ? AND org_id = ?`, ...vals);
    return { ok: true, asset: get("SELECT * FROM assets WHERE id = ?", id) };
  });
}
