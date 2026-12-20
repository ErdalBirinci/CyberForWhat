"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw, XCircle } from "lucide-react";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate } from "./ui";

type Job = {
  id: number; target: string; target_type: string; status: string; progress: number; phase: string | null; error: string | null; created_at: string;
  started_at: string | null; finished_at: string | null; scheduled_for: string | null; trigger_source: string; attempts: number; max_attempts: number;
  asset_hostname: string | null; profile_name: string | null; modules: string[]; logs: { ts: string; level: string; message: string }[];
  summary: { checks?: number; ok?: number; withFindings?: number; errors?: number; unavailable?: number; skipped?: number; info?: number; changes?: number; modules?: string[]; failedModules?: string[] };
};
type Result = { id: number; module: string; check_name: string; status: string; summary: string | null; details: Record<string, unknown>; created_at: string };

export default function ScanDetail({ orgId, jobId, canCreate, canExecute }: { orgId: number; jobId: number; canCreate: boolean; canExecute: boolean }) {
  const { t } = useLocale();
  const [job, setJob] = useState<Job | null>(null);
  const [results, setResults] = useState<Result[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<number | null>(null);

  const load = useCallback(async () => {
    const r = await api<{ job: Job; results: Result[] }>(`/api/orgs/${orgId}/scans/${jobId}`);
    if (!r.ok) { setErr(r.data.error || t("error.generic")); return; }
    setJob(r.data.job); setResults(r.data.results); setErr("");
  }, [orgId, jobId, t]);

  useEffect(() => {
    load();
    const iv = window.setInterval(() => {
      setJob((cur) => {
        if (cur && !["queued", "running", "scheduled"].includes(cur.status)) return cur;
        load();
        return cur;
      });
    }, 2500);
    return () => window.clearInterval(iv);
  }, [load]);

  const act = async (action: "cancel" | "retry") => {
    setBusy(true);
    const r = await api(`/api/orgs/${orgId}/scans/${jobId}`, "POST", { action });
    setBusy(false);
    if (!r.ok) { setErr(r.data.error || t("error.generic")); return; }
    await load();
  };

  if (err && !job) return <div className="cfw-panel border-rose-400/40 p-6 text-sm text-rose-200">{err}</div>;
  if (!job) return <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("common.loading")}</div>;
  const s = job.summary || {};
  const active = ["queued", "running", "scheduled"].includes(job.status);
  const dur = job.started_at ? Math.max(0, Math.round(((job.finished_at ? Date.parse(job.finished_at) : Date.now()) - Date.parse(job.started_at)) / 1000)) : null;

  return (
    <div className="space-y-5">
      <div className="text-xs text-slate-500"><Link href={`/app/${orgId}/scans`} className="hover:text-cyan-200">← {t("scans.title")}</Link></div>
      {err && <div className="rounded-xl border border-rose-400/40 bg-rose-400/10 px-4 py-3 text-[13px] text-rose-200">{err}</div>}

      <div className="cfw-panel p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="cfw-mono text-xs text-slate-500">#{job.id}</span>
              <span className={`cfw-badge ${job.status === "completed" ? "sev-low" : job.status === "failed" ? "sev-critical" : job.status === "partially_completed" ? "sev-medium" : job.status === "running" ? "sev-medium" : "sev-info"}`}>{t(`sstatus.${job.status}`)}</span>
              <span className="cfw-chip !text-[10.5px]">{t(`scans.trigger.${job.trigger_source}`) || job.trigger_source}</span>
            </div>
            <h1 className="cfw-mono mt-2 break-all text-xl font-bold text-white">{job.target}</h1>
            <p className="mt-1 text-[12px] text-slate-400">{job.target_type === "repo" ? t("scans.target_repo") : (job.profile_name || job.modules.map((m) => t(`scans.module.${m}`)).join(", "))}</p>
          </div>
          <div className="flex gap-2">
            {canCreate && active && <button onClick={() => act("cancel")} disabled={busy} className="cfw-btn cfw-btn-danger cfw-btn-sm"><XCircle size={14} /> {t("scans.cancel")}</button>}
            {canExecute && ["failed", "cancelled", "partially_completed"].includes(job.status) && <button onClick={() => act("retry")} disabled={busy} className="cfw-btn cfw-btn-primary cfw-btn-sm"><RefreshCw size={14} /> {t("scans.retry")}</button>}
          </div>
        </div>

        <div className="mt-5">
          <div className="flex items-center justify-between text-[11.5px] text-slate-400"><span>{t("scans.progress")}: {job.progress}%{job.phase ? ` · ${t("scans.phase")}: ${job.phase}` : ""}</span><span>{active ? t("common.loading") : ""}</span></div>
          <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-800"><div className={`h-full rounded-full transition-all ${job.status === "failed" ? "bg-rose-400" : "bg-cyan-400"}`} style={{ width: `${job.progress}%` }} /></div>
        </div>

        <div className="mt-5 grid gap-3 text-[12px] sm:grid-cols-2 lg:grid-cols-4">
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("common.created")}</div><div className="cfw-mono mt-1 text-slate-200">{fmtDate(job.created_at)}</div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("scans.started")}</div><div className="cfw-mono mt-1 text-slate-200">{fmtDate(job.started_at)}</div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("scans.finished")}</div><div className="cfw-mono mt-1 text-slate-200">{fmtDate(job.finished_at)}</div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("scans.duration")}</div><div className="cfw-mono mt-1 text-slate-200">{dur === null ? "—" : `${dur}s`} · {job.attempts}/{job.max_attempts}</div></div>
        </div>
        {job.scheduled_for && job.status === "scheduled" && <p className="mt-3 text-[12px] text-amber-200">{t("scans.scheduled_for")}: {fmtDate(job.scheduled_for)}</p>}
        {job.error && <div className="mt-4 rounded-xl border border-rose-400/30 bg-rose-400/10 px-4 py-3 text-[12.5px] text-rose-200">{job.error}</div>}
        {s.checks !== undefined && (
          <p className="mt-4 text-[12.5px] text-slate-300">{t("scans.check_status_summary", { ok: s.ok ?? 0, finding: s.withFindings ?? 0, info: s.info ?? 0, skipped: s.skipped ?? 0, error: s.errors ?? 0, unavailable: s.unavailable ?? 0 })}</p>
        )}
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.5fr_1fr]">
        <div className="cfw-panel overflow-hidden">
          <div className="border-b border-white/5 px-5 py-4"><h2 className="cfw-h3">{t("scans.results")} ({results.length})</h2></div>
          {results.length === 0 ? <div className="p-6 text-xs text-slate-500">{active ? t("common.loading") : t("dash.no_data")}</div> : (
            <div className="cfw-table-wrap">
              <table className="cfw-table">
                <thead><tr><th>{t("scans.modules")}</th><th>Check</th><th>{t("common.status")}</th><th>{t("common.description")}</th></tr></thead>
                <tbody>
                  {results.map((r) => (
                    <React.Fragment key={r.id}>
                      <tr className="cursor-pointer" onClick={() => setOpen(open === r.id ? null : r.id)}>
                        <td><span className="cfw-chip !text-[10.5px]">{t(`scans.module.${r.module}`) || r.module}</span></td>
                        <td className="cfw-mono text-[11.5px] text-slate-200">{r.check_name}</td>
                        <td><span className={`cfw-badge ${r.status === "ok" ? "sev-low" : r.status === "finding" ? "sev-high" : r.status === "error" ? "sev-critical" : r.status === "unavailable" ? "sev-medium" : "sev-info"}`}>{t(`cstatus.${r.status}`) || r.status}</span></td>
                        <td className="max-w-[360px] text-[12px] text-slate-300">{r.summary || "—"}</td>
                      </tr>
                      {open === r.id && (
                        <tr><td colSpan={4}><pre className="cfw-mono max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/70 p-3 text-[11px] text-slate-300">{JSON.stringify(r.details, null, 2)}</pre></td></tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("scans.logs")}</h2>
          <div className="mt-3 max-h-[520px] space-y-1.5 overflow-auto rounded-xl border border-white/5 bg-slate-950/60 p-3">
            {job.logs.length === 0 && <div className="text-xs text-slate-500">{t("dash.no_data")}</div>}
            {job.logs.map((l, i) => (
              <div key={i} className="cfw-mono text-[11px] leading-relaxed">
                <span className="text-slate-600">{l.ts.slice(11, 19)}</span>{" "}
                <span className={l.level === "error" ? "text-rose-300" : l.level === "warn" ? "text-amber-200" : "text-slate-300"}>[{l.level}]</span>{" "}
                <span className="text-slate-300">{l.message}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
