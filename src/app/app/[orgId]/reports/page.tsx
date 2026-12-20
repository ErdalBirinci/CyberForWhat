"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate, useOrgId } from "@/components/org/ui";
import { LOCALES, LOCALE_NAMES } from "@/i18n";

type Report = { id: number; type: string; title: string; format: string; locale: string; version: number; assessment_id: string; period_from: string | null; period_to: string | null; is_demo: number; created_at: string };
const TYPES = ["executive", "attack_surface", "domain", "dns", "email_auth", "tls", "network", "http", "secrets", "disclosure", "remediation", "monitoring", "comparison"];
const FORMATS = ["json", "csv", "pdf", "docx", "xlsx"];

export default function ReportsPage() {
  const orgId = useOrgId();
  const { t, locale } = useLocale();
  const [reports, setReports] = useState<Report[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [form, setForm] = useState<{ type: string; format: string; locale: string; periodFrom: string; periodTo: string }>({ type: "executive", format: "pdf", locale, periodFrom: "", periodTo: "" });

  const load = useCallback(async () => {
    const r = await api<{ reports: Report[] }>(`/api/orgs/${orgId}/reports`);
    if (r.ok) setReports(r.data.reports);
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const generate = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    const body: Record<string, unknown> = { type: form.type, format: form.format, locale: form.locale };
    if (form.periodFrom) body.periodFrom = new Date(form.periodFrom).toISOString();
    if (form.periodTo) body.periodTo = new Date(form.periodTo + "T23:59:59").toISOString();
    const r = await api<{ id: number; assessmentId: string }>(`/api/orgs/${orgId}/reports`, "POST", body);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    setMsg({ kind: "ok", text: `${t("common.saved")} · ${r.data.assessmentId}` });
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("reports.title")} sub={t("reports.subtitle")} icon={FileText} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}

      <form onSubmit={generate} className="cfw-panel p-5">
        <h2 className="cfw-h3">{t("reports.generate")}</h2>
        <div className="mt-4 grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          <div><label className="cfw-label" htmlFor="rtype">{t("reports.type")}</label><select id="rtype" className="cfw-select" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>{TYPES.map((x) => <option key={x} value={x}>{t(`reports.type.${x}`)}</option>)}</select></div>
          <div><label className="cfw-label" htmlFor="rfmt">{t("reports.format")}</label><select id="rfmt" className="cfw-select" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>{FORMATS.map((x) => <option key={x} value={x}>{x.toUpperCase()}</option>)}</select></div>
          <div><label className="cfw-label" htmlFor="rloc">{t("reports.locale")}</label><select id="rloc" className="cfw-select" value={form.locale} onChange={(e) => setForm({ ...form, locale: e.target.value })}>{LOCALES.map((l) => <option key={l} value={l}>{LOCALE_NAMES[l]}</option>)}</select></div>
          <div className="grid grid-cols-2 gap-2">
            <div><label className="cfw-label" htmlFor="rfrom">{t("reports.period_from")}</label><input id="rfrom" type="date" className="cfw-input" value={form.periodFrom} onChange={(e) => setForm({ ...form, periodFrom: e.target.value })} /></div>
            <div><label className="cfw-label" htmlFor="rto">{t("reports.period_to")}</label><input id="rto" type="date" className="cfw-input" value={form.periodTo} onChange={(e) => setForm({ ...form, periodTo: e.target.value })} /></div>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary">{busy ? t("common.loading") : t("reports.generate")}</button>
          <p className="max-w-3xl text-[11.5px] text-slate-500">{t("reports.snapshot_note")} {t("reports.plan_note")}</p>
        </div>
      </form>

      {reports.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("reports.no_reports")}</div> : (
        <div className="cfw-panel cfw-table-wrap">
          <table className="cfw-table">
            <thead><tr><th>{t("reports.type")}</th><th>{t("reports.format")}</th><th>{t("reports.locale")}</th><th>{t("reports.assessment_id")}</th><th>{t("reports.version")}</th><th>{t("common.created")}</th><th>{t("common.download")}</th></tr></thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id}>
                  <td><div className="text-slate-100">{t(`reports.type.${r.type}`)}</div><div className="mt-0.5 text-[10.5px] text-slate-500">{r.title}</div></td>
                  <td><span className="cfw-chip !text-[10.5px]">{r.format.toUpperCase()}</span></td>
                  <td className="text-[12px] uppercase text-slate-400">{r.locale}</td>
                  <td className="cfw-mono text-[11px] text-slate-300">{r.assessment_id}</td>
                  <td className="font-mono text-slate-300">v{r.version}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(r.created_at)}</td>
                  <td><a href={`/api/orgs/${orgId}/reports/${r.id}/download`} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]"><Download size={12} /> {r.format}</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
