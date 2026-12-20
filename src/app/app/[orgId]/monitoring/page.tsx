"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Activity, Play, Plus, Trash2 } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate, useOrgId } from "@/components/org/ui";

type Schedule = { id: number; name: string; frequency: string; interval_hours: number | null; day_of_week: number | null; hour_utc: number; modules: string[]; enabled: number; next_run_at: string | null; last_run_at: string | null };
type Event = { id: number; event_type: string; summary: string; severity: string; previous_json: string | null; current_json: string | null; created_at: string };
const MODS = ["dns", "tls", "http", "network", "disclosure"];

export default function MonitoringPage() {
  const orgId = useOrgId();
  const { t, locale } = useLocale();
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [entitled, setEntitled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [form, setForm] = useState({ name: "", frequency: "weekly", day_of_week: 1, hour_utc: 2, interval_hours: 24, modules: ["dns", "tls", "http", "disclosure"] as string[] });
  const [open, setOpen] = useState<number | null>(null);

  const load = useCallback(async () => {
    const r = await api<{ schedules: Schedule[]; events: Event[]; entitled: boolean }>(`/api/orgs/${orgId}/monitoring`);
    if (!r.ok) return;
    setSchedules(r.data.schedules); setEvents(r.data.events); setEntitled(r.data.entitled);
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const days = Array.from({ length: 7 }, (_, i) => new Date(Date.UTC(2024, 0, 7 + i)).toLocaleDateString(locale, { weekday: "short", timeZone: "UTC" }));

  const create = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/monitoring`, "POST", form);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    setForm({ ...form, name: "" }); setMsg({ kind: "ok", text: t("common.saved") }); load();
  };
  const patch = async (id: number, body: Record<string, unknown>) => {
    setBusy(true);
    const r = await api(`/api/orgs/${orgId}/monitoring/${id}`, "PATCH", body);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    load();
  };
  const remove = async (id: number) => {
    if (!confirm(t("common.confirm"))) return;
    setBusy(true);
    const r = await api(`/api/orgs/${orgId}/monitoring/${id}`, "DELETE");
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    load();
  };
  const runDue = async () => {
    setBusy(true);
    const r = await api<{ triggered?: number }>(`/api/orgs/${orgId}/monitoring`, "POST", { action: "run_due" });
    setBusy(false);
    setMsg(r.ok ? { kind: "ok", text: `${t("common.saved")} (${JSON.stringify(r.data.triggered ?? 0)})` } : { kind: "err", text: r.data.error || t("error.generic") });
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("mon.title")} sub={t("mon.subtitle")} icon={Activity}
        actions={<button onClick={runDue} disabled={busy} className="cfw-btn cfw-btn-sm"><Play size={14} /> {t("mon.run_due")}</button>} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
      {!entitled && <div className="cfw-panel border-amber-400/30 p-4 text-[13px] text-amber-100">{t("mon.plan_note")}</div>}

      {entitled && (
        <form onSubmit={create} className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("mon.new_schedule")}</h2>
          <div className="mt-4 grid gap-3 md:grid-cols-2 lg:grid-cols-4">
            <div><label className="cfw-label" htmlFor="sname">{t("common.name")}</label><input id="sname" className="cfw-input" required minLength={2} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div><label className="cfw-label" htmlFor="freq">{t("mon.frequency")}</label>
              <select id="freq" className="cfw-select" value={form.frequency} onChange={(e) => setForm({ ...form, frequency: e.target.value })}>
                {["daily", "weekly", "monthly", "custom"].map((f) => <option key={f} value={f}>{t(`mon.${f}`)}</option>)}
              </select>
            </div>
            {form.frequency === "custom" ? (
              <div><label className="cfw-label" htmlFor="iv">{t("mon.custom")} (h)</label><input id="iv" type="number" min={1} max={720} className="cfw-input" value={form.interval_hours} onChange={(e) => setForm({ ...form, interval_hours: Number(e.target.value) })} /></div>
            ) : form.frequency === "weekly" || form.frequency === "monthly" ? (
              <div><label className="cfw-label" htmlFor="dow">{t("mon.day")}</label>
                <select id="dow" className="cfw-select" value={form.day_of_week} onChange={(e) => setForm({ ...form, day_of_week: Number(e.target.value) })}>
                  {days.map((d, i) => <option key={i} value={i}>{d}</option>)}
                </select>
              </div>
            ) : <div />}
            <div><label className="cfw-label" htmlFor="hour">{t("mon.hour")} (UTC)</label><input id="hour" type="number" min={0} max={23} className="cfw-input" value={form.hour_utc} onChange={(e) => setForm({ ...form, hour_utc: Number(e.target.value) })} /></div>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {MODS.map((m) => (
              <label key={m} className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11.5px] ${form.modules.includes(m) ? "border-cyan-400/45 bg-cyan-400/10 text-cyan-100" : "border-white/10 text-slate-400"}`}>
                <input type="checkbox" className="hidden" checked={form.modules.includes(m)} onChange={() => setForm({ ...form, modules: form.modules.includes(m) ? form.modules.filter((x) => x !== m) : [...form.modules, m] })} />
                {t(`scans.module.${m}`)}
              </label>
            ))}
          </div>
          <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary mt-4"><Plus size={15} /> {t("common.create")}</button>
        </form>
      )}

      <div className="cfw-panel overflow-hidden">
        <div className="border-b border-white/5 px-5 py-3.5"><h2 className="cfw-h3">{t("mon.schedules")} ({schedules.length})</h2></div>
        {schedules.length === 0 ? <div className="p-6 text-xs text-slate-500">{t("mon.plan_note")}</div> : (
          <div className="cfw-table-wrap"><table className="cfw-table">
            <thead><tr><th>{t("common.name")}</th><th>{t("mon.frequency")}</th><th>{t("scans.modules")}</th><th>{t("mon.next_run")}</th><th>{t("mon.last_run")}</th><th>{t("common.status")}</th><th>{t("common.actions")}</th></tr></thead>
            <tbody>
              {schedules.map((s) => (
                <tr key={s.id}>
                  <td className="text-slate-100">{s.name}</td>
                  <td className="text-[12px] text-slate-300">{t(`mon.${s.frequency}`)}{s.frequency === "custom" ? ` · ${s.interval_hours}h` : s.frequency === "weekly" || s.frequency === "monthly" ? ` · ${days[s.day_of_week ?? 0]} ${String(s.hour_utc).padStart(2, "0")}:00 UTC` : ` · ${String(s.hour_utc).padStart(2, "0")}:00 UTC`}</td>
                  <td className="text-[11.5px] text-slate-400">{s.modules.map((m) => t(`scans.module.${m}`)).join(", ")}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(s.next_run_at)}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(s.last_run_at)}</td>
                  <td><span className={`cfw-badge ${s.enabled ? "sev-low" : "sev-info"}`}>{s.enabled ? t("common.enabled") : t("common.disabled")}</span></td>
                  <td>
                    <div className="flex gap-1.5">
                      <button onClick={() => patch(s.id, { enabled: !s.enabled })} disabled={busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{s.enabled ? t("common.disabled") : t("common.enabled")}</button>
                      <button onClick={() => remove(s.id)} disabled={busy} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]"><Trash2 size={12} /></button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>

      <div className="cfw-panel overflow-hidden">
        <div className="border-b border-white/5 px-5 py-3.5"><h2 className="cfw-h3">{t("mon.events")} ({events.length})</h2></div>
        {events.length === 0 ? <div className="p-6 text-xs text-slate-500">{t("mon.no_events")}</div> : (
          <div className="divide-y divide-white/5">
            {events.map((ev) => {
              const label = t(`mon.event.${ev.event_type}`);
              return (
                <div key={ev.id} className="px-5 py-3.5">
                  <button className="flex w-full items-start justify-between gap-3 text-left" onClick={() => setOpen(open === ev.id ? null : ev.id)}>
                    <div>
                      <div className="text-[13px] font-medium text-slate-100">{label.startsWith("mon.event.") ? ev.event_type : label}</div>
                      <div className="mt-0.5 text-[12px] text-slate-400">{ev.summary}</div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2"><span className={`cfw-badge sev-${ev.severity}`}>{t(`sev.${ev.severity}`)}</span><span className="cfw-mono text-[10.5px] text-slate-500">{fmtDate(ev.created_at)}</span></div>
                  </button>
                  {open === ev.id && (ev.previous_json || ev.current_json) && (
                    <div className="mt-3 grid gap-3 md:grid-cols-2">
                      <div><div className="mb-1 text-[10.5px] font-bold uppercase tracking-wider text-slate-500">{t("mon.previous")}</div><pre className="cfw-mono max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/70 p-3 text-[10.5px] text-slate-300">{ev.previous_json || "—"}</pre></div>
                      <div><div className="mb-1 text-[10.5px] font-bold uppercase tracking-wider text-slate-500">{t("mon.current")}</div><pre className="cfw-mono max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/70 p-3 text-[10.5px] text-slate-300">{ev.current_json || "—"}</pre></div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
