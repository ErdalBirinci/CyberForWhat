import Link from "next/link";
import { Network } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import ForceGraph, { type GLink, type GNode } from "@/components/ForceGraph";
import { all } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

type A = { id: number; asset_type: string; hostname: string | null; ip: string | null; port: number | null; service: string | null; ownership_status: string; removed_at: string | null };

export default async function GraphPage({ params }: { params: Promise<{ orgId: string }> }) {
  const orgId = Number((await params).orgId);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "assets.read");
  const { t } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND is_demo = 0";
  const assets = all<A>(`SELECT id, asset_type, hostname, ip, port, service, ownership_status, removed_at FROM assets WHERE org_id = ?${demo}`, orgId);
  const rels = all<{ source_asset_id: number; target_asset_id: number; relation_type: string; inferred: number }>("SELECT source_asset_id, target_asset_id, relation_type, inferred FROM asset_relationships WHERE org_id = ?", orgId);
  const certs = all<{ id: number; asset_id: number | null; hostname: string; valid_to: string | null; issuer: string | null }>(`SELECT id, asset_id, hostname, valid_to, issuer FROM certificates WHERE org_id = ?${demo}`, orgId);
  const dns = all<{ id: number; asset_id: number; name: string; record_type: string }>(`SELECT id, asset_id, name, record_type FROM dns_records WHERE org_id = ?${demo} AND record_type IN ('A','MX','TXT','CAA','NS') GROUP BY asset_id, name, record_type LIMIT 60`, orgId);

  const nodes: GNode[] = [];
  const links: GLink[] = [];
  const idMap = new Map<number, string>();
  const labelOf = (a: A) => a.asset_type === "service" ? `${a.ip || a.hostname || ""}:${a.port || ""}${a.service ? " " + a.service : ""}` : a.asset_type === "ip" ? (a.ip || a.hostname || "") : (a.hostname || a.ip || "");
  const statusOf = (a: A): string | undefined => a.removed_at ? "historical" : a.ownership_status === "verified" ? "verified" : a.ownership_status === "pending" ? "pending" : a.ownership_status;
  for (const a of assets) {
    if (a.asset_type === "repository") continue;
    const nid = `a${a.id}`;
    idMap.set(a.id, nid);
    nodes.push({ id: nid, label: labelOf(a), type: a.asset_type === "domain" ? "domain" : a.asset_type === "subdomain" ? "subdomain" : a.asset_type === "ip" ? "ip" : a.asset_type === "service" ? "service" : "domain", status: statusOf(a), detail: `${t(`atype.${a.asset_type}`)} · ${t(`astatus.${a.ownership_status}`)}${a.removed_at ? " · removed" : ""}` });
  }
  for (const r of rels) {
    const s = idMap.get(r.source_asset_id); const tId = idMap.get(r.target_asset_id);
    if (s && tId) links.push({ source: s, target: tId, label: r.relation_type, inferred: !!r.inferred });
  }
  const hostToNode = new Map<string, string>();
  for (const a of assets) if (a.hostname) hostToNode.set(a.hostname.toLowerCase(), `a${a.id}`);
  for (const c of certs) {
    const cid = `c${c.id}`;
    const target = (c.asset_id && idMap.get(c.asset_id)) || hostToNode.get(c.hostname.toLowerCase());
    if (!target) continue;
    nodes.push({ id: cid, label: `cert · ${c.hostname}`, type: "certificate", status: c.valid_to && Date.parse(c.valid_to) < Date.now() + 30 * 86400000 ? "finding" : "verified", detail: `${c.issuer || "unknown issuer"}${c.valid_to ? " · expires " + c.valid_to.slice(0, 10) : ""}` });
    links.push({ source: cid, target, label: "certificate_for", inferred: true });
  }
  for (const d of dns) {
    const target = idMap.get(d.asset_id);
    if (!target) continue;
    const did = `d${d.id}`;
    nodes.push({ id: did, label: `${d.record_type} · ${d.name}`, type: "dns", status: "info", detail: `${d.record_type} record for ${d.name}` });
    links.push({ source: did, target, label: "dns_record", inferred: true });
  }

  return (
    <div>
      <PageHeader
        title={t("assets.graph")}
        sub={t("assets.graph_hint")}
        icon={Network}
        actions={<Link href={`/app/${orgId}/assets`} className="cfw-btn cfw-btn-sm">← {t("assets.assets_list")}</Link>}
      />
      <div className="cfw-panel p-4 md:p-6">
        {nodes.length === 0 ? <div className="py-16 text-center text-sm text-slate-500">{t("assets.no_assets")}</div> : (
          <ForceGraph
            nodes={nodes}
            links={links}
            height={620}
            labels={{ search: t("assets.graph_search"), selected: t("assets.graph_selected"), inferred: "inferred", legend: t("assets.graph"), empty: t("assets.no_assets") }}
            demoNote={access.org.is_demo ? t("common.demo_data") : undefined}
          />
        )}
      </div>
    </div>
  );
}
