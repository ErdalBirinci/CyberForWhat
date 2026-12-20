import Link from "next/link";
import { ShieldAlert } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { all, get } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

type Row = { id: number; title: string; severity: string; category: string; status: string; asset_label: string | null; risk_score: number; confidence: string; owner_name: string | null; first_detected: string; last_observed: string; due_date: string | null };

export default async function FindingsPage({ params, searchParams }: { params: Promise<{ orgId: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const orgId = Number((await params).orgId);
  const sp = await searchParams;
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "findings.read");
  const { t } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND f.is_demo = 0";
  const severity = typeof sp.severity === "string" ? sp.severity : "";
  const status = typeof sp.status === "string" ? sp.status : "";
  const category = typeof sp.category === "string" ? sp.category : "";
  const q = typeof sp.q === "string" ? sp.q.slice(0, 100) : "";

  const where: string[] = ["f.org_id = ?" + demo];
  const args: unknown[] = [orgId];
  if (["critical", "high", "medium", "low", "info"].includes(severity)) { where.push("f.severity = ?"); args.push(severity); }
  if (status === "open") where.push("f.status NOT IN ('resolved','false_positive','accepted_risk','mitigated')");
  else if (["new", "open", "acknowledged", "in_progress", "accepted_risk", "mitigated", "resolved", "reopened", "false_positive"].includes(status)) { where.push("f.status = ?"); args.push(status); }
  if (category) { where.push("f.category = ?"); args.push(category); }
  if (q) { where.push("(f.title LIKE ? OR f.asset_label LIKE ? OR f.code LIKE ?)"); args.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  const base = `FROM findings f LEFT JOIN users u ON u.id = f.owner_user_id WHERE ${where.join(" AND ")}`;
  const rows = all<Row>(`SELECT f.id, f.title, f.severity, f.category, f.status, f.asset_label, f.risk_score, f.confidence, u.name AS owner_name, f.first_detected, f.last_observed, f.due_date ${base} ORDER BY CASE f.status WHEN 'resolved' THEN 1 WHEN 'false_positive' THEN 2 WHEN 'accepted_risk' THEN 3 ELSE 0 END, f.risk_score DESC, f.id DESC LIMIT 500`, ...args);
  const total = get<{ c: number }>(`SELECT COUNT(*) AS c ${base}`, ...args)?.c ?? 0;
  const cats = ["attack_surface", "dns_misconfiguration", "email_authentication", "tls_weakness", "certificate_expiration", "http_security", "network_exposure", "secret_exposure", "vulnerability_disclosure", "ownership_uncertainty", "configuration_drift"];
  const sevCounts = all<{ severity: string; c: number }>(`SELECT f.severity, COUNT(*) AS c FROM findings f WHERE f.org_id = ?${demo} AND f.status NOT IN ('resolved','false_positive','accepted_risk','mitigated') GROUP BY f.severity`, orgId);
  const sc = (s: string) => sevCounts.find((x) => x.severity === s)?.c ?? 0;
  const baseUrl = `/app/${orgId}/findings`;

  return (
    <div className="space-y-5">
      <PageHeader title={t("findings.title")} sub={t("findings.subtitle")} icon={ShieldAlert} />

      <div className="flex flex-wrap gap-2">
        <Link href={baseUrl} className={`cfw-chip !text-[11px] ${!severity && !status ? "!border-cyan-400/50 !text-cyan-100" : ""}`}>{t("common.all")} ({total})</Link>
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
          <Link key={s} href={`${baseUrl}?severity=${s}`} className={`cfw-chip !text-[11px] ${severity === s ? "!border-cyan-400/50 !text-cyan-100" : ""}`}>
            <span className={`inline-block h-2 w-2 rounded-full sev-dot-${s}`} style={{ background: { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#60a5fa", info: "#94a3b8" }[s] }} /> {t(`sev.${s}`)} ({sc(s)})
          </Link>
        ))}
        <Link href={`${baseUrl}?status=open`} className={`cfw-chip !text-[11px] ${status === "open" ? "!border-cyan-400/50 !text-cyan-100" : ""}`}>{t("common.open")}</Link>
        <Link href={`${baseUrl}?status=resolved`} className={`cfw-chip !text-[11px] ${status === "resolved" ? "!border-cyan-400/50 !text-cyan-100" : ""}`}>{t("fstatus.resolved")}</Link>
      </div>

      <form method="GET" action={baseUrl} className="cfw-panel grid gap-3 p-4 md:grid-cols-[1fr_200px_200px_auto] md:items-end">
        <div><label className="cfw-label" htmlFor="q">{t("common.search")}</label><input id="q" name="q" defaultValue={q} className="cfw-input" placeholder={t("findings.title")} /></div>
        <div><label className="cfw-label" htmlFor="category">{t("findings.filter_category")}</label><select id="category" name="category" defaultValue={category} className="cfw-select"><option value="">{t("common.all")}</option>{cats.map((c) => <option key={c} value={c}>{t(`cat.${c}`)}</option>)}</select></div>
        <div><label className="cfw-label" htmlFor="fstatus">{t("findings.filter_status")}</label><select id="fstatus" name="status" defaultValue={status} className="cfw-select"><option value="">{t("common.all")}</option>{["open", "new", "acknowledged", "in_progress", "accepted_risk", "mitigated", "resolved", "reopened", "false_positive"].map((s) => <option key={s} value={s}>{s === "open" ? t("common.open") : t(`fstatus.${s}`)}</option>)}</select></div>
        <button type="submit" className="cfw-btn cfw-btn-primary">{t("common.filter")}</button>
        {severity && <input type="hidden" name="severity" value={severity} />}
      </form>

      <p className="text-[11.5px] text-slate-500">{t("findings.showing", { n: rows.length, total })} · {t("findings.severity_help")}</p>

      {rows.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("findings.no_findings")}</div> : (
        <div className="cfw-panel cfw-table-wrap">
          <table className="cfw-table">
            <thead><tr><th>{t("common.severity")}</th><th>{t("findings.title")}</th><th>{t("common.category")}</th><th>{t("common.asset")}</th><th>{t("common.risk_score")}</th><th>{t("common.status")}</th><th>{t("common.owner")}</th><th>{t("findings.last_observed")}</th></tr></thead>
            <tbody>
              {rows.map((f) => (
                <tr key={f.id}>
                  <td><span className={`cfw-badge sev-${f.severity}`}>{t(`sev.${f.severity}`)}</span></td>
                  <td><Link href={`${baseUrl}/${f.id}`} className="font-medium text-slate-100 hover:text-cyan-200">{f.title}</Link><div className="mt-0.5 text-[10.5px] text-slate-500">{t("common.confidence")}: {f.confidence}</div></td>
                  <td className="text-[11.5px] text-slate-400">{t(`cat.${f.category}`)}</td>
                  <td className="cfw-mono max-w-[190px] truncate text-[11px] text-slate-400">{f.asset_label || "—"}</td>
                  <td className="font-mono text-slate-200">{Math.round(f.risk_score)}</td>
                  <td><span className="cfw-chip !text-[10.5px]">{t(`fstatus.${f.status}`)}</span></td>
                  <td className="text-[11.5px] text-slate-400">{f.owner_name || "—"}</td>
                  <td className="cfw-mono text-[10.5px] text-slate-500">{f.last_observed.slice(0, 10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
