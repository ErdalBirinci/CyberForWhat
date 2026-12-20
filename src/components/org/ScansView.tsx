"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Play, Radar, RefreshCw, XCircle } from "lucide-react";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate } from "./ui";

export type JobRow = {
  id: number; target: string; target_type: string; status: string; progress: number; phase: string | null; error: string | null;
  created_at: string; started_at: string | null; finished_at: string | null; scheduled_for: string | null; trigger_source: string;
  asset_hostname: string | null; profile_name: string | null; requested_by_name: string | null; modules: string[];
  summary: { checks?: number; ok?: number; withFindings?: number; errors?: number; unavailable?: number; skipped?: number; info?: number };
};
type Profile = { id: number; name: string; description: string | null; modules: string[]; port_profile: string | null };

const MODULES = ["discovery", "dns", "tls", "http", "network", "secrets", "disclosure"] as const;
const PORTS = ["web", "remote_admin", "mail", "database", "file", "infrastructure", "full_safe"] as const;

export default function ScansView({ orgId, isDemo, jobs, profiles, assets, repos, ent, used, canCreate, canExecute, presetAssetId }: {
  orgId: number; isDemo: boolean; jobs: JobRow[]; profiles: Profile[]; assets: { id: number; hostname: string }[]; repos: { id: number; url: string }[];
  ent: { scanModules: string[]; maxScansPerMonth: number }; used: number; canCreate: boolean; canExecute: boolean; presetAssetId?: number;
}) {
  const { t } = useLocale();
  const router = useRouter();
  const [kind, setKind] = useState<"domain" | "repo">("domain");
  const [assetId, setAssetId] = useState(presetAssetId ? String(presetAssetId) : (assets[0]?.id ? String(assets[0].id) : ""));
  const [repoId, setRepoId] = useState(repos[0]?.id ? String(repos[0].id) : "");
  const [profileId, setProfileId] = useState("");
  const [modules, setModules] = useState<string[]>(["dns", "tls", "http", "disclosure"]);
  const [portProfile, setPortProfile] = useState("web");
  const [when, setWhen] = useState<"now" | "later">("now");
  const [scheduledFor, setScheduledFor] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const toggleModule = (m: string) => setModules((cur) => cur.includes(m) ? cur.filter((x) => x !== m) : [...cur, m]);

  const launch = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    const body: Record<string, unknown> = { targetType: kind };
    if (kind === "domain") {
      body.assetId = Number(assetId);
      if (profileId) body.profileId = Number(profileId); else body.modules = modules;
      if (modules.includes("network") || profileId) body.portProfile = portProfile;
    } else {
      body.target = repos.find((r) => String(r.id) === repoId)?.url;
    }
    if (when === "later" && scheduledFor) body.scheduledFor = new Date(scheduledFor).toISOString();
    const r = await api<{ jobId: number }>(`/api/orgs/${orgId}/scans`, "POST", body);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    router.push(`/app/${orgId}/scans/${r.data.jobId}`);
  };

  const jobAction = async (id: number, action: "cancel" | "retry") => {
    setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/scans/${id}`, "POST", { action });
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    router.refresh();
  };

  const duration = (j: JobRow) => {
    if (!j.started_at) return "—";
    const end = j.finished_at ? Date.parse(j.finished_at) : Date.now();
    const s = Math.max(0, Math.round((end - Date.parse(j.started_at)) / 1000));
    return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
  };

  return (
    <div className="space-y-5">
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}

      {isDemo ? (
        <div className="cfw-panel border-amber-400/30 p-5 text-[13px] text-amber-100">{t("common.demo_banner")}</div>
      ) : canCreate ? (
        <form onSubmit={launch} className="cfw-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="cfw-h3 flex items-center gap-2"><Radar size={16} className="text-cyan-300" /> {t("scans.new")}</h2>
            <span className="cfw-chip !text-[11px]">{used} / {ent.maxScansPerMonth} {t("pricing.scans_month")}</span>
          </div>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <div className="space-y-3">
              <div>
                <span className="cfw-label">{t("scans.target")}</span>
                <div className="flex gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
                  {(["domain", "repo"] as const).map((k) => (
                    <button type="button" key={k} onClick={() => setKind(k)} disabled={k === "repo" && repos.length === 0} className={`flex-1 rounded-lg px-3 py-1.5 text-xs font-semibold ${kind === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"} disabled:opacity-40`}>
                      {k === "domain" ? t("scans.target_domain") : t("scans.target_repo")}
                    </button>
                  ))}
                </div>
              </div>
              {kind === "domain" ? (
                assets.length === 0 ? <p className="text-xs text-amber-200">{t("scans.authorization_required")}</p> : (
                  <select className="cfw-select" value={assetId} onChange={(e) => setAssetId(e.target.value)} aria-label={t("scans.target_domain")}>
                    {assets.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
                  </select>
                )
              ) : (
                <select className="cfw-select" value={repoId} onChange={(e) => setRepoId(e.target.value)} aria-label={t("scans.target_repo")}>
                  {repos.map((r) => <option key={r.id} value={r.id}>{r.url}</option>)}
                </select>
              )}
              {kind === "domain" && (
                <>
                  <div>
                    <label className="cfw-label" htmlFor="profile">{t("scans.profile")}</label>
                    <select id="profile" className="cfw-select" value={profileId} onChange={(e) => setProfileId(e.target.value)}>
                      <option value="">{t("common.custom") || "Custom"}</option>
                      {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                    </select>
                  </div>
                  {!profileId && (
                    <div>
                      <span className="cfw-label">{t("scans.modules")}</span>
                      <div className="flex flex-wrap gap-2">
                        {MODULES.map((m) => {
                          const allowed = ent.scanModules.includes(m);
                          return (
                            <label key={m} className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11.5px] ${modules.includes(m) ? "border-cyan-400/45 bg-cyan-400/10 text-cyan-100" : "border-white/10 text-slate-400"} ${!allowed ? "cursor-not-allowed opacity-40" : ""}`}>
                              <input type="checkbox" className="hidden" checked={modules.includes(m)} disabled={!allowed} onChange={() => toggleModule(m)} />
                              {t(`scans.module.${m}`)}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  )}
                  {(modules.includes("network") || profileId) && (
                    <div>
                      <label className="cfw-label" htmlFor="port">{t("scans.port_profile")}</label>
                      <select id="port" className="cfw-select" value={portProfile} onChange={(e) => setPortProfile(e.target.value)}>
                        {PORTS.map((p) => <option key={p} value={p}>{p}</option>)}
                      </select>
                    </div>
                  )}
                </>
              )}
            </div>
            <div className="space-y-3">
              <div>
                <span className="cfw-label">{t("scans.schedule")}</span>
                <div className="flex gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
                  {(["now", "later"] as const).map((k) => (
                    <button type="button" key={k} onClick={() => setWhen(k)} className={`flex-1 rounded-lg px-3 py-1.5 text-xs font-semibold ${when === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}>{k === "now" ? t("scans.schedule_now") : t("scans.schedule_later")}</button>
                  ))}
                </div>
              </div>
              {when === "later" && <div><label className="cfw-label" htmlFor="sched">{t("scans.scheduled_for")}</label><input id="sched" type="datetime-local" className="cfw-input" value={scheduledFor} onChange={(e) => setScheduledFor(e.target.value)} required /></div>}
              <p className="text-[11.5px] leading-relaxed text-slate-500">{t("scans.estimate")}</p>
              <p className="text-[11.5px] leading-relaxed text-slate-500">{t("scans.authorization_required")}</p>
              <button type="submit" disabled={busy || (kind === "domain" && assets.length === 0) || (kind === "repo" && repos.length === 0)} className="cfw-btn cfw-btn-primary w-full"><Play size={15} /> {busy ? t("common.loading") : t("scans.launch")}</button>
            </div>
          </div>
        </form>
      ) : null}

      {jobs.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("scans.no_scans")}</div> : (
        <div className="cfw-panel cfw-table-wrap">
          <table className="cfw-table">
            <thead><tr><th>#</th><th>{t("scans.target")}</th><th>{t("common.status")}</th><th>{t("scans.progress")}</th><th>{t("scans.trigger")}</th><th>{t("common.created")}</th><th>{t("scans.duration")}</th><th>{t("common.actions")}</th></tr></thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td className="cfw-mono text-slate-400">#{j.id}</td>
                  <td>
                    <Link href={`/app/${orgId}/scans/${j.id}`} className="cfw-mono text-[12px] text-slate-100 hover:text-cyan-200">{j.target}</Link>
                    <div className="mt-0.5 text-[10.5px] text-slate-500">{j.target_type === "repo" ? t("scans.target_repo") : (j.profile_name || j.modules.map((m) => t(`scans.module.${m}`)).join(", "))}</div>
                  </td>
                  <td><span className={`cfw-badge ${j.status === "completed" ? "sev-low" : j.status === "failed" ? "sev-critical" : j.status === "partially_completed" ? "sev-medium" : j.status === "running" ? "sev-medium" : "sev-info"}`}>{t(`sstatus.${j.status}`)}</span></td>
                  <td>
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-800"><div className="h-full rounded-full bg-cyan-400" style={{ width: `${j.progress}%` }} /></div>
                      <span className="font-mono text-[11px] text-slate-400">{j.progress}%</span>
                    </div>
                  </td>
                  <td className="text-[11.5px] text-slate-400">{t(`scans.trigger.${j.trigger_source}`) || j.trigger_source}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(j.created_at)}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">{duration(j)}</td>
                  <td>
                    <div className="flex flex-wrap gap-1.5">
                      <Link href={`/app/${orgId}/scans/${j.id}`} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("common.view")}</Link>
                      {canCreate && ["queued", "running", "scheduled", "awaiting_authorization"].includes(j.status) && <button onClick={() => jobAction(j.id, "cancel")} disabled={busy} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]"><XCircle size={12} /> {t("scans.cancel")}</button>}
                      {canExecute && ["failed", "cancelled", "partially_completed"].includes(j.status) && <button onClick={() => jobAction(j.id, "retry")} disabled={busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]"><RefreshCw size={12} /> {t("scans.retry")}</button>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
