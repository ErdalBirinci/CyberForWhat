import { all, get, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { normalizeLocale } from "@/i18n";
import { createReport, REPORT_FORMATS, REPORT_TYPES, type ReportFormat, type ReportType } from "@/lib/reports";
import { orgEntitlements } from "@/lib/plans";

type Params = { params: Promise<{ orgId: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    await requireOrg(req, orgId, "reports.read");
    const rows = all<Record<string, unknown>>("SELECT id, type, title, format, locale, version, assessment_id, period_from, period_to, created_by, is_demo, created_at FROM reports WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", orgId);
    return { reports: rows };
  });
}

export async function POST(req: Request, { params }: Params) {
  return withApi(async () => {
    const orgId = Number((await params).orgId);
    const ctx = await requireOrg(req, orgId, "reports.generate");
    const body = (await req.json().catch(() => ({}))) as { type?: string; format?: string; locale?: string; periodFrom?: string; periodTo?: string };
    const type = String(body.type || "") as ReportType;
    const format = String(body.format || "json") as ReportFormat;
    if (!REPORT_TYPES.includes(type)) throw new ApiError(400, "Invalid report type.");
    if (!REPORT_FORMATS.includes(format)) throw new ApiError(400, "Invalid report format.");
    const ent = orgEntitlements(orgId);
    if (["pdf", "docx", "xlsx"].includes(format) && !ent.pdfReports) throw new ApiError(403, "PDF, DOCX and XLSX reports require the Professional or Enterprise / MSP plan. JSON and CSV are available on your plan.", "plan_limit");
    const org = get<{ default_locale: string; settings_json: string }>("SELECT default_locale, settings_json FROM organizations WHERE id = ?", orgId)!;
    const locale = normalizeLocale(body.locale || org.default_locale || ctx.user!.locale);
    const from = body.periodFrom && !Number.isNaN(Date.parse(body.periodFrom)) ? new Date(body.periodFrom).toISOString() : null;
    const to = body.periodTo && !Number.isNaN(Date.parse(body.periodTo)) ? new Date(body.periodTo).toISOString() : null;
    const { id, snapshot } = createReport(orgId, type, format, { locale, userId: ctx.user!.id, periodFrom: from, periodTo: to });
    audit(orgId, ctx.user!.id, "report.generated", "report", id, { type, format, locale, assessmentId: snapshot.meta.assessmentId }, ctx.ip);
    return { ok: true, id, assessmentId: snapshot.meta.assessmentId, version: snapshot.meta.version };
  });
}
