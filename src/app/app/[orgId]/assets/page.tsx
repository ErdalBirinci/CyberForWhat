import { Network } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import AssetsView, { type AssetRow, type DomainRow, type RangeRow } from "@/components/org/AssetsView";
import { all, parseJson } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";
import { verificationRecordName, verificationRecordValue } from "@/lib/verify";

export const dynamic = "force-dynamic";

export default async function AssetsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const orgId = Number((await params).orgId);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "assets.read");
  const { t } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND a.is_demo = 0";
  const domains = all<Record<string, unknown>>("SELECT * FROM verified_domains WHERE org_id = ? ORDER BY created_at DESC", orgId).map((r) => ({
    ...(r as unknown as DomainRow),
    record_name: verificationRecordName(String(r.domain)),
    record_value: verificationRecordValue(r as never),
  })) as DomainRow[];
  const ranges = all<RangeRow>("SELECT id, cidr, label, authorization_doc, status, expires_at, verified_at FROM authorized_ip_ranges WHERE org_id = ? ORDER BY created_at DESC", orgId);
  const assets = all<AssetRow>(
    `SELECT a.id, a.asset_type, a.hostname, a.ip, a.port, a.protocol, a.service, a.ownership_status, a.scope_status, a.discovery_source, a.first_seen, a.last_seen, a.business_criticality, a.removed_at
     FROM assets a WHERE a.org_id = ?${demo} AND a.removed_at IS NULL
     ORDER BY CASE a.asset_type WHEN 'domain' THEN 0 WHEN 'subdomain' THEN 1 WHEN 'ip' THEN 2 WHEN 'service' THEN 3 ELSE 4 END, COALESCE(a.hostname, a.ip)`, orgId
  );
  const settings = parseJson<Record<string, unknown>>(access.org.settings_json, {});
  const dkimSelectors = (settings.dkim_selectors as Record<string, string[]> | undefined) || {};
  return (
    <div>
      <PageHeader title={t("assets.title")} sub={t("assets.subtitle")} icon={Network} />
      <AssetsView
        orgId={orgId}
        canWrite={access.can("assets.write")}
        canVerify={access.can("targets.verify") || access.role === "owner"}
        isDemo={!!access.org.is_demo}
        initialDomains={domains}
        initialRanges={ranges}
        assets={assets}
        dkimSelectors={dkimSelectors}
      />
    </div>
  );
}
