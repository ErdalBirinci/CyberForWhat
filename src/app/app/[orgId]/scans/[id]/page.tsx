import { notFound } from "next/navigation";
import ScanDetail from "@/components/org/ScanDetail";
import { get } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";

export const dynamic = "force-dynamic";

export default async function ScanDetailPage({ params }: { params: Promise<{ orgId: string; id: string }> }) {
  const p = await params;
  const orgId = Number(p.orgId);
  const id = Number(p.id);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "scans.read");
  if (!Number.isInteger(id) || id <= 0) notFound();
  if (!get("SELECT id FROM scan_jobs WHERE id = ? AND org_id = ?", id, orgId)) notFound();
  return <ScanDetail orgId={orgId} jobId={id} canCreate={access.can("scans.create")} canExecute={access.can("scans.execute")} />;
}
