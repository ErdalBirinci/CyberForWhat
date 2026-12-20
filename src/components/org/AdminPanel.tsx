"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Activity, Building2, FileText, Shield, Users } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale, LocaleSwitcher } from "@/components/LocaleProvider";
import { api, fmtBytes, fmtDate } from "@/components/org/ui";

type Plan = { id: string; name: string; price_month: number; price_year: number; currency: string; limits: Record<string, unknown>; features: string[]; active: number };
type Overview = {
  orgs: { id: number; name: string; is_demo: number; suspended_at: string | null; created_at: string; plan_id: string | null; members: number; assets: number; open_findings: number }[];
  users: { id: number; email: string; name: string; is_platform_admin: number; mfa_enabled: number; locked_until: string | null; email_verified_at: string | null; created_at: string; last_login_at: string | null }[];
  jobs: { id: number; org_id: number; target: string; target_type: string; status: string; progress: number; phase: string | null; created_at: string; error: string | null; is_demo: number }[];
  plans: Plan[];
  outbox: { id: number; to_email: string; subject: string; status: string; created_at: string }[];
  audit: { id: number; org_id: number | null; action: string; entity_type: string | null; entity_id: string | null; created_at: string; actor_email: string | null }[];
  settings: { kill_switch: boolean; max_concurrent_jobs: number; asset_removal_threshold: number; payment_provider: string };
  health: { db: string; dbSize: number; schedulerStarted: boolean; emailProvider: string; aiProvider: string; running: number; queued: number };
};

export default function AdminPanel({ userName }: { userName: string }) {
  const { t } = useLocale();
  const [tab, setTab] = useState<"orgs" | "users" | "plans" | "settings" | "jobs" | "audit" | "outbox">("orgs");
  const [d, setD] = useState<Overview | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [reason, setReason] = useState("");
  const [st, setSt] = useState({ kill_switch: false, max_concurrent_jobs: 2, asset_removal_threshold: 3, payment_provider: "not_configured" });
  const [planEdit, setPlanEdit] = useState<Record<string, { price_month: string; price_year: string; limits: string; features: string; active: boolean }>>({});
  const [newPlan, setNewPlan] = useState({ id: "", name: "", price_month: "0", price_year: "0", limits: "{}", features: "[]" });

  const load = useCallback(async () => {
    const r = await api<Overview>("/api/admin/overview");
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.forbidden") }); return; }
    setD(r.data);
    setSt({ kill_switch: r.data.settings.kill_switch, max_concurrent_jobs: r.data.settings.max_concurrent_jobs, asset_removal_threshold: r.data.settings.asset_removal_threshold, payment_provider: r.data.settings.payment_provider });
    const pe: Record<string, { price_month: string; price_year: string; limits: string; features: string; active: boolean }> = {};
    for (const p of r.data.plans) pe[p.id] = { price_month: String(p.price_month), price_year: String(p.price_year), limits: JSON.stringify(p.limits, null, 1), features: JSON.stringify(p.features), active: !!p.active };
    setPlanEdit(pe);
  }, [t]);
  useEffect(() => { load(); }, [load]);

  const flash = (kind: "ok" | "err", text: string) => { setMsg({ kind, text }); window.setTimeout(() => setMsg(null), 6000); };
  const call = async (key: string, url: string, method: "PATCH" | "POST", body: Record<string, unknown>, okText?: string) => {
    setBusy(key);
    const r = await api(url, method, body);
    setBusy(null);
    flash(r.ok ? "ok" : "err", r.ok ? okText || t("common.saved") : r.data.error || t("error.generic"));
    if (r.ok) load();
    return r.ok;
  };
  const saveSettings = () => call("settings", "/api/admin", "PATCH", { target: "settings", settings: st, reason }, t("common.saved"));
  const savePlan = async (id: string) => {
    const p = planEdit[id];
    let limits: unknown; let features: unknown;
    try { limits = JSON.parse(p.limits); features = JSON.parse(p.features); } catch { flash("err", "Limits and features must be valid JSON."); return; }
    await call("plan-" + id, "/api/admin", "PATCH", { target: "plan", id, plan: { price_month: Number(p.price_month), price_year: Number(p.price_year), limits, features, active: p.active }, reason });
  };
  const createPlan = async () => {
    let limits: unknown; let features: unknown;
    try { limits = JSON.parse(newPlan.limits); features = JSON.parse(newPlan.features); } catch { flash("err", "Limits and features must be valid JSON."); return; }
    const ok = await call("newplan", "/api/admin", "PATCH", { target: "plan", id: "new", plan: { id: newPlan.id, name: newPlan.name, price_month: Number(newPlan.price_month), price_year: Number(newPlan.price_year), limits, features }, reason });
    if (ok) setNewPlan({ id: "", name: "", price_month: "0", price_year: "0", limits: "{}", features: "[]" });
  };

  if (!d) return <div className="mx-auto max-w-6xl px-6 py-10"><div className="cfw-panel p-8 text-center text-sm text-slate-500">{msg?.text || t("common.loading")}</div></div>;
  const tabs: [typeof tab, string, React.ComponentType<{ size?: number }>][] = [["orgs", t("admin.orgs"), Building2], ["users", t("admin.users"), Users], ["plans", t("admin.plans"), FileText], ["settings", t("admin.settings"), Shield], ["jobs", t("admin.jobs"), Activity], ["audit", t("admin.audit"), FileText], ["outbox", t("admin.outbox"), FileText]];

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-white/5 bg-[rgba(4,8,15,0.85)] backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-3 px-4 md:px-6">
          <div className="flex items-center gap-3">
            <Link href="/" className="flex items-center gap-2"><span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20"><Shield size={16} className="text-cyan-300" /></span><span className="font-bold text-white">CyberFor<span className="text-cyan-300">What</span></span></Link>
            <span className="cfw-chip !text-[11px]">{t("role.platform_admin")}</span>
          </div>
          <div className="flex items-center gap-2"><span className="hidden text-xs text-slate-400 sm:inline">{userName}</span><LocaleSwitcher /><Link href="/app" className="cfw-btn cfw-btn-sm">{t("app.nav.dashboard")}</Link></div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl space-y-5 px-4 py-7 md:px-6">
        <PageHeader title={t("admin.title")} sub={t("admin.subtitle")} icon={Shield} />
        {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
        <div className="cfw-panel grid gap-3 p-4 text-[12px] sm:grid-cols-2 lg:grid-cols-4">
          <div><div className="text-slate-500">DB</div><div className="mt-0.5 font-semibold text-emerald-300">{d.health.db} · {fmtBytes(d.health.dbSize)}</div></div>
          <div><div className="text-slate-500">{t("admin.scheduler")}</div><div className="mt-0.5 font-semibold text-slate-200">{d.health.schedulerStarted ? "running" : "stopped"}</div></div>
          <div><div className="text-slate-500">{t("admin.running_jobs")} / {t("admin.queued_jobs")}</div><div className="mt-0.5 font-mono font-semibold text-slate-200">{d.health.running} / {d.health.queued}</div></div>
          <div><div className="text-slate-500">{t("admin.email_status")} · {t("admin.ai_provider")}</div><div className="mt-0.5 font-semibold text-slate-200">{d.health.emailProvider} · {d.health.aiProvider}</div></div>
        </div>
        <p className="text-[11.5px] text-slate-500">{t("admin.health_note")} {t("admin.access_logged")}</p>

        <div className="flex flex-wrap gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
          {tabs.map(([k, label, I]) => (
            <button key={k} onClick={() => setTab(k)} className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold ${tab === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}><I size={13} /> {label}</button>
          ))}
        </div>

        <div className="cfw-panel p-3">
          <label className="cfw-label" htmlFor="reason">{t("admin.support_reason")}</label>
          <input id="reason" className="cfw-input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t("admin.support_reason")} />
        </div>

        {tab === "orgs" && (
          <div className="cfw-panel cfw-table-wrap">
            <table className="cfw-table">
              <thead><tr><th>ID</th><th>{t("common.organization")}</th><th>{t("app.nav.plan")}</th><th>Members</th><th>Assets</th><th>Open findings</th><th>{t("common.status")}</th><th>{t("common.actions")}</th></tr></thead>
              <tbody>
                {d.orgs.map((o) => (
                  <tr key={o.id}>
                    <td className="cfw-mono text-slate-400">#{o.id}</td>
                    <td><Link href={`/app/${o.id}`} className="font-medium text-slate-100 hover:text-cyan-200">{o.name}</Link>{o.is_demo ? <span className="cfw-badge sev-medium ml-2">DEMO</span> : null}</td>
                    <td>
                      <select className="cfw-select !w-auto !py-1 !text-[11.5px]" value={o.plan_id || ""} disabled={!!busy} onChange={(e) => call("plan" + o.id, `/api/admin/orgs/${o.id}`, "PATCH", { action: "set_plan", planId: e.target.value, notes: reason })} aria-label={t("admin.set_plan")}>
                        {!o.plan_id && <option value="">—</option>}
                        {d.plans.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                      </select>
                    </td>
                    <td className="font-mono text-slate-300">{o.members}</td>
                    <td className="font-mono text-slate-300">{o.assets}</td>
                    <td className="font-mono text-slate-300">{o.open_findings}</td>
                    <td>{o.suspended_at ? <span className="cfw-badge sev-critical">suspended</span> : <span className="cfw-badge sev-low">active</span>}</td>
                    <td>
                      {o.suspended_at
                        ? <button onClick={() => call("sus" + o.id, `/api/admin/orgs/${o.id}`, "PATCH", { action: "unsuspend", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("admin.unsuspend")}</button>
                        : <button onClick={() => call("sus" + o.id, `/api/admin/orgs/${o.id}`, "PATCH", { action: "suspend", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]">{t("admin.suspend")}</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "users" && (
          <div className="cfw-panel cfw-table-wrap">
            <table className="cfw-table">
              <thead><tr><th>{t("common.name")}</th><th>{t("common.email")}</th><th>Admin</th><th>MFA</th><th>Locked</th><th>Last login</th><th>{t("common.actions")}</th></tr></thead>
              <tbody>
                {d.users.map((u) => (
                  <tr key={u.id}>
                    <td className="text-slate-100">{u.name}</td>
                    <td className="text-[12px] text-slate-400">{u.email}</td>
                    <td>{u.is_platform_admin ? <span className="cfw-badge sev-medium">admin</span> : "—"}</td>
                    <td>{u.mfa_enabled ? "✓" : "—"}</td>
                    <td>{u.locked_until && Date.parse(u.locked_until) > Date.now() ? <span className="cfw-badge sev-critical">locked</span> : "—"}</td>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(u.last_login_at)}</td>
                    <td>
                      <div className="flex flex-wrap gap-1.5">
                        {u.locked_until && Date.parse(u.locked_until) > Date.now()
                          ? <button onClick={() => call("u" + u.id, "/api/admin", "PATCH", { target: "user", id: u.id, action: "unlock", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("admin.unlock_user")}</button>
                          : <button onClick={() => call("u" + u.id, "/api/admin", "PATCH", { target: "user", id: u.id, action: "lock", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">Lock</button>}
                        {u.is_platform_admin
                          ? <button onClick={() => call("u" + u.id, "/api/admin", "PATCH", { target: "user", id: u.id, action: "remove_admin", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("admin.remove_admin")}</button>
                          : <button onClick={() => call("u" + u.id, "/api/admin", "PATCH", { target: "user", id: u.id, action: "make_admin", reason })} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("admin.make_admin")}</button>}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "plans" && (
          <div className="space-y-4">
            {d.plans.map((p) => {
              const pe = planEdit[p.id]; if (!pe) return null;
              return (
                <div key={p.id} className="cfw-panel p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div><span className="font-bold text-slate-100">{p.name}</span> <span className="cfw-mono text-[11px] text-slate-500">({p.id})</span></div>
                    <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={pe.active} onChange={(e) => setPlanEdit({ ...planEdit, [p.id]: { ...pe, active: e.target.checked } })} /> {t("admin.plan_active")}</label>
                  </div>
                  <div className="mt-3 grid gap-3 md:grid-cols-2 lg:grid-cols-4">
                    <div><label className="cfw-label">{t("admin.plan_price_month")} (€)</label><input type="number" className="cfw-input" value={pe.price_month} onChange={(e) => setPlanEdit({ ...planEdit, [p.id]: { ...pe, price_month: e.target.value } })} /></div>
                    <div><label className="cfw-label">{t("admin.plan_price_year")} (€)</label><input type="number" className="cfw-input" value={pe.price_year} onChange={(e) => setPlanEdit({ ...planEdit, [p.id]: { ...pe, price_year: e.target.value } })} /></div>
                    <div className="md:col-span-2"><label className="cfw-label">{t("admin.plan_limits")}</label><textarea className="cfw-input cfw-mono min-h-[92px] !text-[11px]" value={pe.limits} onChange={(e) => setPlanEdit({ ...planEdit, [p.id]: { ...pe, limits: e.target.value } })} /></div>
                    <div className="md:col-span-3 lg:col-span-4"><label className="cfw-label">{t("admin.plan_features")}</label><textarea className="cfw-input cfw-mono min-h-[60px] !text-[11px]" value={pe.features} onChange={(e) => setPlanEdit({ ...planEdit, [p.id]: { ...pe, features: e.target.value } })} /></div>
                  </div>
                  <button onClick={() => savePlan(p.id)} disabled={!!busy} className="cfw-btn cfw-btn-primary cfw-btn-sm mt-3">{t("common.save")}</button>
                </div>
              );
            })}
            <div className="cfw-panel p-5">
              <h2 className="cfw-h3">{t("common.add")}</h2>
              <div className="mt-3 grid gap-3 md:grid-cols-3 lg:grid-cols-5">
                <input className="cfw-input" placeholder="id" value={newPlan.id} onChange={(e) => setNewPlan({ ...newPlan, id: e.target.value })} aria-label="Plan ID" />
                <input className="cfw-input" placeholder={t("common.name")} value={newPlan.name} onChange={(e) => setNewPlan({ ...newPlan, name: e.target.value })} aria-label={t("common.name")} />
                <input className="cfw-input" type="number" placeholder={t("admin.plan_price_month")} value={newPlan.price_month} onChange={(e) => setNewPlan({ ...newPlan, price_month: e.target.value })} aria-label={t("admin.plan_price_month")} />
                <input className="cfw-input" type="number" placeholder={t("admin.plan_price_year")} value={newPlan.price_year} onChange={(e) => setNewPlan({ ...newPlan, price_year: e.target.value })} aria-label={t("admin.plan_price_year")} />
                <button onClick={createPlan} disabled={!!busy || newPlan.id.length < 2 || newPlan.name.length < 2} className="cfw-btn cfw-btn-primary">{t("common.create")}</button>
              </div>
              <div className="mt-3 grid gap-3 md:grid-cols-2">
                <div><label className="cfw-label">{t("admin.plan_limits")}</label><textarea className="cfw-input cfw-mono min-h-[70px] !text-[11px]" value={newPlan.limits} onChange={(e) => setNewPlan({ ...newPlan, limits: e.target.value })} /></div>
                <div><label className="cfw-label">{t("admin.plan_features")}</label><textarea className="cfw-input cfw-mono min-h-[70px] !text-[11px]" value={newPlan.features} onChange={(e) => setNewPlan({ ...newPlan, features: e.target.value })} /></div>
              </div>
            </div>
          </div>
        )}

        {tab === "settings" && (
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("admin.settings")}</h2>
            <div className="mt-4 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              <div className="cfw-panel-soft p-4">
                <div className="text-[12px] font-semibold text-slate-200">{t("admin.kill_switch")}</div>
                <p className="mt-1 text-[11px] text-slate-500">{t("set.kill_note")}</p>
                <button onClick={() => setSt({ ...st, kill_switch: !st.kill_switch })} className={`cfw-btn cfw-btn-sm mt-3 w-full ${st.kill_switch ? "cfw-btn-primary" : "cfw-btn-danger"}`}>{st.kill_switch ? `${t("admin.kill_switch")}: ${t("admin.kill_on")}` : `${t("admin.kill_switch")}: ${t("admin.kill_off")}`}</button>
              </div>
              <div><label className="cfw-label">{t("admin.max_concurrent")}</label><input type="number" min={1} max={16} className="cfw-input" value={st.max_concurrent_jobs} onChange={(e) => setSt({ ...st, max_concurrent_jobs: Number(e.target.value) })} /></div>
              <div><label className="cfw-label">Asset removal threshold</label><input type="number" min={2} max={10} className="cfw-input" value={st.asset_removal_threshold} onChange={(e) => setSt({ ...st, asset_removal_threshold: Number(e.target.value) })} /></div>
              <div><label className="cfw-label">Payment provider</label><select className="cfw-select" value={st.payment_provider} onChange={(e) => setSt({ ...st, payment_provider: e.target.value })}><option value="not_configured">not_configured</option><option value="stripe">stripe</option></select></div>
            </div>
            <button onClick={saveSettings} disabled={!!busy} className="cfw-btn cfw-btn-primary mt-4">{t("admin.save_settings")}</button>
            <p className="mt-3 text-[11.5px] text-slate-500">{t("pricing.billing_note")}</p>
          </div>
        )}

        {tab === "jobs" && (
          <div className="cfw-panel cfw-table-wrap">
            <table className="cfw-table">
              <thead><tr><th>#</th><th>Org</th><th>{t("scans.target")}</th><th>{t("common.status")}</th><th>{t("scans.progress")}</th><th>{t("common.created")}</th><th>{t("common.actions")}</th></tr></thead>
              <tbody>
                {d.jobs.map((j) => (
                  <tr key={j.id}>
                    <td className="cfw-mono text-slate-400">#{j.id}</td>
                    <td className="cfw-mono text-slate-300"><Link href={`/app/${j.org_id}/scans/${j.id}`} className="hover:text-cyan-200">org {j.org_id}</Link></td>
                    <td className="cfw-mono max-w-[260px] truncate text-[11.5px] text-slate-200">{j.target}{j.is_demo ? " (demo)" : ""}</td>
                    <td><span className={`cfw-badge ${j.status === "completed" ? "sev-low" : j.status === "failed" ? "sev-critical" : j.status === "running" ? "sev-medium" : "sev-info"}`}>{j.status}</span></td>
                    <td className="font-mono text-[11px] text-slate-400">{j.progress}% {j.phase || ""}</td>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(j.created_at)}</td>
                    <td><Link href={`/app/${j.org_id}/scans/${j.id}`} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("common.view")}</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "audit" && (
          <div className="cfw-panel cfw-table-wrap">
            <table className="cfw-table">
              <thead><tr><th>{t("common.date")}</th><th>Org</th><th>Actor</th><th>{t("common.actions")}</th><th>Entity</th></tr></thead>
              <tbody>
                {d.audit.map((a) => (
                  <tr key={a.id}>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(a.created_at)}</td>
                    <td className="cfw-mono text-slate-300">{a.org_id ? `#${a.org_id}` : "—"}</td>
                    <td className="text-[12px] text-slate-300">{a.actor_email || "system"}</td>
                    <td className="cfw-mono text-[11.5px] text-cyan-200">{a.action}</td>
                    <td className="text-[11.5px] text-slate-400">{a.entity_type}{a.entity_id ? ` #${a.entity_id}` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="p-4 text-[11.5px] text-slate-500">{t("admin.audit_note")}</p>
          </div>
        )}

        {tab === "outbox" && (
          <div className="cfw-panel cfw-table-wrap">
            <p className="p-4 text-[11.5px] text-slate-500">{d.health.emailProvider === "unconfigured" ? t("admin.email_unconfigured") : t("admin.email_status")}</p>
            <table className="cfw-table">
              <thead><tr><th>{t("common.date")}</th><th>To</th><th>Subject</th><th>{t("common.status")}</th></tr></thead>
              <tbody>
                {d.outbox.map((o) => (
                  <tr key={o.id}>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(o.created_at)}</td>
                    <td className="text-[12px] text-slate-300">{o.to_email}</td>
                    <td className="text-[12px] text-slate-300">{o.subject}</td>
                    <td><span className={`cfw-badge ${o.status === "sent" ? "sev-low" : "sev-medium"}`}>{o.status}</span></td>
                  </tr>
                ))}
                {d.outbox.length === 0 && <tr><td colSpan={4} className="text-center text-xs text-slate-500">{t("admin.none")}</td></tr>}
              </tbody>
            </table>
          </div>
        )}
        <p className="text-[11px] text-slate-600">{t("admin.demo_org")} · {t("admin.ai_local")}</p>
      </main>
    </div>
  );
}
