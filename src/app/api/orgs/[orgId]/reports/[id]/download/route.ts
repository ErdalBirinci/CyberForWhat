import { get, parseJson } from "@/lib/db";
import { ApiError, requireOrg } from "@/lib/api";
import { orgEntitlements } from "@/lib/plans";
import { getReportSnapshot, renderReport, type ReportFormat, type ReportSnapshot } from "@/lib/reports";
import { audit } from "@/lib/audit";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function GET(req: Request, { params }: Params) {
  try {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "reports.read");
    const row = get<{ id: number; type: string; format: string; version: number; assessment_id: string; snapshot_json: string }>("SELECT id, type, format, version, assessment_id, snapshot_json FROM reports WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!row) return new Response(JSON.stringify({ error: "Report not found." }), { status: 404, headers: { "content-type": "application/json" } });
    const format = row.format as ReportFormat;
    const ent = orgEntitlements(orgId);
    if (["pdf", "docx", "xlsx"].includes(format) && !ent.pdfReports) {
      return new Response(JSON.stringify({ error: "This format requires the Professional or Enterprise / MSP plan." }), { status: 403, headers: { "content-type": "application/json" } });
    }
    // Always render from the stored snapshot (reproducible report).
    const snapshot = getReportSnapshot(row.id, orgId) || parseJson<ReportSnapshot>(row.snapshot_json, null as never);
    if (!snapshot) return new Response(JSON.stringify({ error: "Report snapshot unavailable." }), { status: 500, headers: { "content-type": "application/json" } });
    const out = await renderReport(snapshot, format);
    audit(orgId, ctx.user!.id, "report.downloaded", "report", row.id, { format }, ctx.ip);
    const filename = `CyberForWhat-${row.type}-${row.assessment_id}-v${row.version}.${out.extension}`;
    const body = typeof out.data === "string" ? out.data : new Uint8Array(out.data);
    return new Response(body, { status: 200, headers: { "Content-Type": out.contentType, "Content-Disposition": `attachment; filename="${filename}"`, "Cache-Control": "no-store" } });
  } catch (e) {
    if (e instanceof ApiError) return new Response(JSON.stringify({ error: e.message }), { status: e.status, headers: { "content-type": "application/json" } });
    console.error("[report download]", e);
    return new Response(JSON.stringify({ error: "Report generation failed." }), { status: 500, headers: { "content-type": "application/json" } });
  }
}
