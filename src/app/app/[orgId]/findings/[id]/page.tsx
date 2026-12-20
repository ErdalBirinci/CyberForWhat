import { notFound } from "next/navigation";
import FindingDetail from "@/components/org/FindingDetail";
import { get } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";

export const dynamic = "force-dynamic";

export default async function FindingDetailPage({ params }: { params: Promise<{ orgId: string; id: string }> }) {
  const p = await params;
  const orgId = Number(p.orgId);
  const id = Number(p.id);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "findings.read");
  if (!Number.isInteger(id) || id <= 0) notFound();
  const row = get<{ id: number }>("SELECT id FROM findings WHERE id = ? AND org_id = ?", id, orgId);
  if (!row) notFound();
  return (
    <FindingDetail
      orgId={orgId}
      findingId={id}
      perms={{ canWrite: access.can("findings.write"), canAccept: access.can("findings.accept_risk"), canAssign: access.can("remediation.assign") }}
    />
  );
}
