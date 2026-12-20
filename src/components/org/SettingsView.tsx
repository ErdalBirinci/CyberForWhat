"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Building2, KeyRound, Plug, ScrollText, Settings as SettingsIcon, ShieldCheck, Users } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate } from "@/components/org/ui";
import { LOCALES, LOCALE_NAMES } from "@/i18n";

type OrgSettings = Record<string, unknown> & { ai_enabled?: boolean; webhook_url?: string; removal_threshold?: number; score_weights?: Record<string, number> };
type OrgResp = { planId: string; org: { id: number; name: string; legal_name: string | null; trading_name: string | null; reg_number: string | null; country: string | null; address: string | null; industry: string | null; company_size: string | null; security_contact: string | null; tech_contact: string | null; default_locale: string; settings: OrgSettings; brand: { report_brand?: string; report_footer?: string } }; role: string };
type Member = { membership_id: number; user_id: number | null; name: string | null; email: string | null; role: string; status: string; created_at: string };
type KeyRow = { id: number; name: string; key_prefix: string; created_at: string; last_used_at: string | null; revoked_at: string | null };
type Integration = { provider: string; status: string; detail: string; last_check_at: string | null; last_check_result: string | null };
type Rel = { id: number; msp_org_id: number; name: string; status: string; authorized_at: string | null };
type AuditRow = { id: number; actor: string | null; actor_email: string | null; action: string; entity_type: string | null; entity_id: string | null; ip: string | null; created_at: string };
type PlanRow = { id: string; name: string; price_month: number; price_year: number; limits: Record<string, unknown>; features: string[] };
const PROVIDERS = ["webhook", "slack", "jira", "github_issues", "siem"];
const WEIGHTS = ["tls", "dns", "email", "http", "network", "secrets", "disclosure", "remediation", "exposure"];

export default function SettingsView({ orgId, perms }: { orgId: number; perms: { settings: boolean; users: boolean; apikeys: boolean; integrations: boolean; audit: boolean } }) {
  const { t, locale } = useLocale();
  const [tab, setTab] = useState<"org" | "members" | "billing" | "security" | "apikeys" | "integrations" | "msp" | "audit">("org");
  const [org, setOrg] = useState<OrgResp | null>(null);
  const [members, setMembers] = useState<Member[]>([]); const [roles, setRoles] = useState<string[]>([]);
  const [keys, setKeys] = useState<KeyRow[]>([]); const [keysEntitled, setKeysEntitled] = useState(true);
  const [integrations, setIntegrations] = useState<Integration[]>([]);
  const [mspList, setMspList] = useState<Rel[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [plans, setPlans] = useState<PlanRow[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const flash = (kind: "ok" | "err", text: string) => { setMsg({ kind, text }); window.setTimeout(() => setMsg(null), 6000); };

  // editable copies
  const [of, setOf] = useState({ legal_name: "", trading_name: "", reg_number: "", country: "", address: "", industry: "", company_size: "", security_contact: "", tech_contact: "", default_locale: "en", webhook_url: "", removal_threshold: 3, ai_enabled: true, report_brand: "", report_footer: "" });
  const [weights, setWeights] = useState<Record<string, string>>({});
  const [invite, setInvite] = useState({ email: "", role: "analyst" });
  const [pwd, setPwd] = useState({ current: "", next: "" });
  const [mfa, setMfa] = useState<{ secret?: string; otpauth?: string; code?: string; password?: string; enabled?: boolean }>({});
  const [keyName, setKeyName] = useState(""); const [newKey, setNewKey] = useState("");
  const [me, setMe] = useState<{ name: string; email: string; mfa_enabled: boolean; email_verified: boolean } | null>(null);

  const load = useCallback(async () => {
    const [o, m, k, ig, ms, pl, men] = await Promise.all([
      api<OrgResp>(`/api/orgs/${orgId}`),
      api<{ members: Member[]; roles: string[] }>(`/api/orgs/${orgId}/members`),
      api<{ keys: KeyRow[]; entitled: boolean }>(`/api/orgs/${orgId}/api-keys`),
      api<{ integrations: Integration[] }>(`/api/orgs/${orgId}/integrations`),
      api<{ asCustomer: Rel[] }>(`/api/orgs/${orgId}/msp`),
      api<{ plans: PlanRow[] }>("/api/plans"),
      api<{ user: { name: string; email: string; mfa_enabled: boolean; email_verified: boolean } | null }>("/api/me"),
    ]);
    if (o.ok) {
      setOrg(o.data);
      const s = o.data.org.settings || {}; const b = o.data.org.brand || {};
      setOf({
        legal_name: o.data.org.legal_name || "", trading_name: o.data.org.trading_name || "", reg_number: o.data.org.reg_number || "", country: o.data.org.country || "",
        address: o.data.org.address || "", industry: o.data.org.industry || "", company_size: o.data.org.company_size || "", security_contact: o.data.org.security_contact || "",
        tech_contact: o.data.org.tech_contact || "", default_locale: o.data.org.default_locale || "en", webhook_url: String(s.webhook_url || ""),
        removal_threshold: Number(s.removal_threshold || 3), ai_enabled: s.ai_enabled !== false, report_brand: b.report_brand || "", report_footer: b.report_footer || "",
      });
      const w = (s.score_weights || {}) as Record<string, number>;
      setWeights(Object.fromEntries(WEIGHTS.map((k2) => [k2, w[k2] !== undefined ? String(w[k2]) : ""])));
    }
    if (m.ok) { setMembers(m.data.members); setRoles(m.data.roles); }
    if (k.ok) { setKeys(k.data.keys); setKeysEntitled(k.data.entitled); }
    if (ig.ok) setIntegrations(ig.data.integrations);
    if (ms.ok) setMspList(ms.data.asCustomer);
    if (pl.ok) setPlans(pl.data.plans);
    if (men.ok && men.data.user) setMe(men.data.user);
    if (perms.audit) { const a = await api<{ events: AuditRow[] }>(`/api/orgs/${orgId}/audit`); if (a.ok) setAudit(a.data.events); }
  }, [orgId, perms.audit]);
  useEffect(() => { load(); }, [load]);

  const saveOrg = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("org");
    const sw: Record<string, number> = {};
    for (const k of WEIGHTS) { const v = weights[k]; if (v !== "" && Number.isFinite(Number(v))) sw[k] = Number(v); }
    const r = await api(`/api/orgs/${orgId}`, "PATCH", {
      legal_name: of.legal_name, trading_name: of.trading_name, reg_number: of.reg_number, country: of.country, address: of.address, industry: of.industry,
      company_size: of.company_size, security_contact: of.security_contact, tech_contact: of.tech_contact, default_locale: of.default_locale,
      settings: { ai_enabled: of.ai_enabled, webhook_url: of.webhook_url, removal_threshold: of.removal_threshold, score_weights: sw },
      brand: { report_brand: of.report_brand, report_footer: of.report_footer },
    });
    setBusy(null); flash(r.ok ? "ok" : "err", r.ok ? t("common.saved") : r.data.error || t("error.generic"));
    if (r.ok) load();
  };
  const inviteMember = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("invite");
    const r = await api<{ message?: string }>(`/api/orgs/${orgId}/members`, "POST", invite);
    setBusy(null); flash(r.ok ? "ok" : "err", r.ok ? r.data.message || t("common.saved") : r.data.error || t("error.generic"));
    if (r.ok) { setInvite({ email: "", role: "analyst" }); load(); }
  };
  const memberAct = async (id: number, method: "PATCH" | "DELETE", body?: Record<string, unknown>) => {
    setBusy("m" + id);
    const r = await api(`/api/orgs/${orgId}/members/${id}`, method, body);
    setBusy(null); if (!r.ok) flash("err", r.data.error || t("error.generic")); else load();
  };
  const changeRole = async (m: Member, role: string) => { if (role === m.role) return; await memberAct(m.membership_id, "PATCH", { role }); };
  const meAct = async (body: Record<string, unknown>, key: string, okText?: string) => {
    setBusy(key);
    const r = await api<{ ok?: boolean; message?: string; secret?: string; otpauth?: string }>("/api/me", "POST", body);
    setBusy(null);
    if (!r.data.ok && r.data.message) { flash("err", r.data.message); return r.data; }
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return r.data; }
    flash("ok", r.data.message || okText || t("common.saved")); return r.data;
  };
  const createKey = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("key");
    const r = await api<{ key?: string }>(`/api/orgs/${orgId}/api-keys`, "POST", { name: keyName });
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    setNewKey(r.data.key || ""); setKeyName(""); load();
  };
  const revokeKey = async (id: number) => { setBusy("k" + id); const r = await api(`/api/orgs/${orgId}/api-keys/${id}`, "DELETE"); setBusy(null); if (!r.ok) flash("err", r.data.error || t("error.generic")); else load(); };
  const testIntegration = async (provider: string) => {
    setBusy("ig" + provider);
    const r = await api<{ ok?: boolean; message?: string }>(`/api/orgs/${orgId}/integrations`, "POST", { provider, action: "test" });
    setBusy(null); flash(r.data.ok ? "ok" : "err", r.data.message || r.data.error || t("error.generic")); load();
  };
  const mspAct = async (id: number, action: string) => { setBusy("msp" + id); const r = await api(`/api/orgs/${orgId}/msp/${id}`, "PATCH", { action }); setBusy(null); if (!r.ok) flash("err", r.data.error || t("error.generic")); else load(); };

  if (!org) return <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("common.loading")}</div>;
  const plan = plans.find((p) => p.id === org.planId) || null;
  const tabs: [typeof tab, string, React.ComponentType<{ size?: number }>][] = [
    ["org", t("set.profile"), Building2], ["members", t("set.members"), Users], ["billing", t("set.billing"), ShieldCheck], ["security", t("set.security"), ShieldCheck],
    ["apikeys", t("set.api_keys"), KeyRound], ["integrations", t("set.integrations"), Plug], ["msp", t("set.msp_access"), Building2], ["audit", t("set.audit"), ScrollText],
  ];

  return (
    <div className="space-y-5">
      <PageHeader title={t("set.title")} sub={org.org.name} icon={SettingsIcon} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
      <div className="flex flex-wrap gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
        {tabs.map(([k, label, I]) => (
          <button key={k} onClick={() => setTab(k)} className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold ${tab === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}><I size={13} /> {label}</button>
        ))}
      </div>

      {tab === "org" && (
        <form onSubmit={saveOrg} className="space-y-5">
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.profile")}</h2>
            <div className="mt-4 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              {([["legal_name", "set.legal_name"], ["trading_name", "set.trading_name"], ["reg_number", "set.reg_number"], ["country", "set.country"], ["industry", "set.industry"], ["company_size", "set.company_size"], ["security_contact", "set.security_contact"], ["tech_contact", "set.tech_contact"]] as const).map(([k, lk]) => (
                <div key={k}><label className="cfw-label" htmlFor={k}>{t(lk)}</label><input id={k} className="cfw-input" value={of[k]} disabled={!perms.settings} onChange={(e) => setOf({ ...of, [k]: e.target.value })} /></div>
              ))}
              <div><label className="cfw-label" htmlFor="def_loc">{t("set.default_locale")}</label><select id="def_loc" className="cfw-select" value={of.default_locale} disabled={!perms.settings} onChange={(e) => setOf({ ...of, default_locale: e.target.value })}>{LOCALES.map((l) => <option key={l} value={l}>{LOCALE_NAMES[l]}</option>)}</select></div>
              <div className="md:col-span-2 lg:col-span-3"><label className="cfw-label" htmlFor="address">{t("set.address")}</label><input id="address" className="cfw-input" value={of.address} disabled={!perms.settings} onChange={(e) => setOf({ ...of, address: e.target.value })} /></div>
            </div>
          </div>
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.scan_prefs")}</h2>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div><label className="cfw-label" htmlFor="wh">{t("set.webhook")}</label><input id="wh" className="cfw-input" placeholder="https://hooks.example.com/cfw" value={of.webhook_url} disabled={!perms.settings} onChange={(e) => setOf({ ...of, webhook_url: e.target.value })} /><p className="mt-1.5 text-[11px] text-slate-500">{t("set.webhook_note")}</p></div>
              <div><label className="cfw-label" htmlFor="rm">Asset removal threshold</label><input id="rm" type="number" min={2} max={10} className="cfw-input" value={of.removal_threshold} disabled={!perms.settings} onChange={(e) => setOf({ ...of, removal_threshold: Number(e.target.value) })} /></div>
              <div><label className="cfw-label" htmlFor="rb">{t("reports.brand_name")}</label><input id="rb" className="cfw-input" value={of.report_brand} disabled={!perms.settings} onChange={(e) => setOf({ ...of, report_brand: e.target.value })} /></div>
              <div><label className="cfw-label" htmlFor="rf">{t("reports.footer_text")}</label><input id="rf" className="cfw-input" value={of.report_footer} disabled={!perms.settings} onChange={(e) => setOf({ ...of, report_footer: e.target.value })} /></div>
            </div>
          </div>
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.score_weights")}</h2>
            <p className="mt-1.5 text-[11.5px] text-slate-500">{t("set.score_weights_note")}</p>
            <div className="mt-4 grid gap-3 sm:grid-cols-3 lg:grid-cols-5">
              {WEIGHTS.map((k) => (
                <div key={k}><label className="cfw-label" htmlFor={`w-${k}`}>{k}</label><input id={`w-${k}`} type="number" min={0} max={100} className="cfw-input" value={weights[k] ?? ""} placeholder="default" disabled={!perms.settings} onChange={(e) => setWeights({ ...weights, [k]: e.target.value })} /></div>
              ))}
            </div>
          </div>
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.ai")}</h2>
            <label className="mt-3 flex items-center gap-2.5 text-[13px] text-slate-200"><input type="checkbox" checked={of.ai_enabled} disabled={!perms.settings} onChange={(e) => setOf({ ...of, ai_enabled: e.target.checked })} /> {t("set.ai_toggle")}</label>
            <p className="mt-1.5 text-[11.5px] text-slate-500">{t("set.ai_note")}</p>
          </div>
          {perms.settings && <button type="submit" disabled={busy === "org"} className="cfw-btn cfw-btn-primary">{busy === "org" ? t("common.loading") : t("common.save")}</button>}
        </form>
      )}

      {tab === "members" && (
        <div className="space-y-5">
          {perms.users && (
            <form onSubmit={inviteMember} className="cfw-panel p-5">
              <h2 className="cfw-h3">{t("set.invite")}</h2>
              <div className="mt-3 flex flex-col gap-3 sm:flex-row">
                <input type="email" required className="cfw-input flex-1" placeholder={t("common.email")} value={invite.email} onChange={(e) => setInvite({ ...invite, email: e.target.value })} aria-label={t("common.email")} />
                <select className="cfw-select sm:w-[220px]" value={invite.role} onChange={(e) => setInvite({ ...invite, role: e.target.value })} aria-label={t("set.invite_role")}>
                  {roles.map((r) => <option key={r} value={r}>{t(`role.${r}`)}</option>)}
                </select>
                <button type="submit" disabled={busy === "invite"} className="cfw-btn cfw-btn-primary">{t("set.invite_cta")}</button>
              </div>
              <p className="mt-2.5 text-[11.5px] text-slate-500">{t("set.invite_note")} {t("auth.invite_note")}</p>
            </form>
          )}
          <div className="cfw-panel cfw-table-wrap">
            <table className="cfw-table">
              <thead><tr><th>{t("set.member")}</th><th>{t("common.email")}</th><th>{t("set.role")}</th><th>{t("common.status")}</th><th>{t("common.actions")}</th></tr></thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.membership_id}>
                    <td className="text-slate-100">{m.name || "—"}</td>
                    <td className="text-[12px] text-slate-400">{m.email}</td>
                    <td>
                      {perms.users ? (
                        <select className="cfw-select !w-auto !py-1 !text-[11.5px]" value={m.role} disabled={busy === "m" + m.membership_id} onChange={(e) => changeRole(m, e.target.value)} aria-label={t("set.role")}>
                          {!roles.includes(m.role) && <option value={m.role}>{t(`role.${m.role}`)}</option>}
                          {roles.map((r) => <option key={r} value={r}>{t(`role.${r}`)}</option>)}
                        </select>
                      ) : <span className="text-[12px] text-slate-300">{t(`role.${m.role}`)}</span>}
                    </td>
                    <td><span className="cfw-chip !text-[10.5px]">{m.status}</span></td>
                    <td>{perms.users && <button onClick={() => memberAct(m.membership_id, "DELETE")} disabled={busy === "m" + m.membership_id} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]">{t("set.remove_member")}</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "billing" && (
        <div className="cfw-panel p-6">
          <h2 className="cfw-h3">{t("set.plan")}</h2>
          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            <div className="cfw-panel-soft p-4"><div className="text-[11px] text-slate-500">{t("app.nav.plan")}</div><div className="mt-1 text-xl font-bold text-cyan-200">{plan?.name || org.planId || "—"}</div></div>
            <div className="cfw-panel-soft p-4"><div className="text-[11px] text-slate-500">{t("pricing.per_month")}</div><div className="mt-1 text-xl font-bold text-slate-100">{plan ? `${plan.price_month} €` : "—"}</div></div>
            <div className="cfw-panel-soft p-4"><div className="text-[11px] text-slate-500">{t("pricing.per_year")}</div><div className="mt-1 text-xl font-bold text-slate-100">{plan ? `${plan.price_year} €` : "—"}</div></div>
          </div>
          {plan && (
            <div className="mt-4 grid gap-2 text-[12.5px] text-slate-300 sm:grid-cols-2">
              {Object.entries(plan.limits).map(([k, v]) => <div key={k} className="cfw-panel-soft px-3 py-2"><span className="text-slate-500">{k}:</span> <span className="font-mono text-slate-200">{typeof v === "boolean" ? (v ? "✓" : "—") : Array.isArray(v) ? v.join(", ") : String(v)}</span></div>)}
            </div>
          )}
          <p className="mt-4 text-[12px] text-slate-500">{t("set.upgrade_note")} {t("pricing.billing_note")}</p>
        </div>
      )}

      {tab === "security" && (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.change_password")}</h2>
            <div className="mt-4 grid gap-3">
              <div><label className="cfw-label" htmlFor="cp">{t("set.current_password")}</label><input id="cp" type="password" className="cfw-input" value={pwd.current} onChange={(e) => setPwd({ ...pwd, current: e.target.value })} /></div>
              <div><label className="cfw-label" htmlFor="np">{t("auth.new_password")}</label><input id="np" type="password" className="cfw-input" value={pwd.next} onChange={(e) => setPwd({ ...pwd, next: e.target.value })} /></div>
              <button onClick={async () => { const r = await meAct({ action: "change_password", password: pwd.current, newPassword: pwd.next }, "pwd"); if (r.ok) setPwd({ current: "", next: "" }); }} disabled={busy === "pwd" || !pwd.current || pwd.next.length < 10} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("set.change_password")}</button>
            </div>
          </div>
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("set.mfa")}</h2>
            <p className="mt-2 text-[12.5px] text-slate-300">{me?.mfa_enabled ? t("set.mfa_on") : t("set.mfa_off")}</p>
            {!me?.mfa_enabled ? (
              <div className="mt-4 grid gap-3">
                {!mfa.secret ? (
                  <button onClick={async () => { const r = await meAct({ action: "mfa_setup" }, "mfa"); if (r.secret) setMfa({ ...mfa, secret: r.secret, otpauth: r.otpauth }); }} disabled={busy === "mfa"} className="cfw-btn cfw-btn-sm">{t("auth.mfa_enable")}</button>
                ) : (
                  <>
                    <div className="rounded-xl border border-cyan-400/25 bg-cyan-400/5 p-3 text-[12px] text-slate-300">
                      <div className="text-slate-500">{t("auth.mfa_secret")}</div>
                      <code className="cfw-mono mt-1 block break-all text-cyan-100">{mfa.secret}</code>
                      <div className="mt-2 text-[11px] text-slate-500">{t("auth.mfa_hint")}</div>
                    </div>
                    <div className="flex gap-2">
                      <input className="cfw-input" inputMode="numeric" placeholder={t("auth.mfa_code")} value={mfa.code || ""} onChange={(e) => setMfa({ ...mfa, code: e.target.value })} aria-label={t("auth.mfa_code")} />
                      <button onClick={async () => { const r = await meAct({ action: "mfa_enable", code: mfa.code || "" }, "mfa"); if (r.ok) { setMfa({}); load(); } }} disabled={busy === "mfa"} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("common.enabled")}</button>
                    </div>
                  </>
                )}
              </div>
            ) : (
              <div className="mt-4 grid gap-3">
                <input type="password" className="cfw-input" placeholder={t("set.current_password")} value={mfa.password || ""} onChange={(e) => setMfa({ ...mfa, password: e.target.value })} aria-label={t("set.current_password")} />
                <input className="cfw-input" inputMode="numeric" placeholder={t("auth.mfa_code")} value={mfa.code || ""} onChange={(e) => setMfa({ ...mfa, code: e.target.value })} aria-label={t("auth.mfa_code")} />
                <button onClick={async () => { const r = await meAct({ action: "mfa_disable", password: mfa.password || "", code: mfa.code || "" }, "mfa"); if (r.ok) { setMfa({}); load(); } }} disabled={busy === "mfa"} className="cfw-btn cfw-btn-sm cfw-btn-danger">{t("set.mfa_off")} → {t("auth.mfa_disable")}</button>
              </div>
            )}
          </div>
          <div className="cfw-panel p-5 lg:col-span-2">
            <h2 className="cfw-h3">{t("set.sessions")}</h2>
            <p className="mt-1.5 text-[12px] text-slate-500">{t("common.yes")} · {me?.email}</p>
            <button onClick={async () => { await meAct({ action: "revoke_sessions" }, "sess"); }} disabled={busy === "sess"} className="cfw-btn cfw-btn-sm mt-3">{t("set.revoke_sessions")}</button>
          </div>
        </div>
      )}

      {tab === "apikeys" && (
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("set.api_keys")}</h2>
          <p className="mt-1.5 text-[12px] text-slate-500">{t("plan.feat.api_access")} · {t("admin.access_logged")}</p>
          {!keysEntitled && <div className="mt-3 rounded-xl border border-amber-400/30 bg-amber-400/10 px-4 py-3 text-[12.5px] text-amber-100">{t("mon.plan_note")}</div>}
          {perms.apikeys && keysEntitled && (
            <form onSubmit={createKey} className="mt-4 flex flex-col gap-3 sm:flex-row">
              <input className="cfw-input flex-1" placeholder={t("set.api_key_name")} value={keyName} onChange={(e) => setKeyName(e.target.value)} required minLength={2} aria-label={t("set.api_key_name")} />
              <button type="submit" disabled={busy === "key"} className="cfw-btn cfw-btn-primary">{t("set.create_key")}</button>
            </form>
          )}
          {newKey && (
            <div className="mt-4 rounded-xl border border-emerald-400/30 bg-emerald-400/10 p-4">
              <div className="text-[12px] font-semibold text-emerald-200">{t("set.key_once")}</div>
              <code className="cfw-mono mt-2 block break-all text-[12.5px] text-emerald-100">{newKey}</code>
            </div>
          )}
          <div className="cfw-table-wrap mt-4">
            <table className="cfw-table">
              <thead><tr><th>{t("common.name")}</th><th>Prefix</th><th>{t("common.created")}</th><th>Last used</th><th>{t("common.status")}</th><th>{t("common.actions")}</th></tr></thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td className="text-slate-100">{k.name}</td>
                    <td className="cfw-mono text-[11px] text-slate-400">{k.key_prefix}…</td>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(k.created_at)}</td>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(k.last_used_at)}</td>
                    <td><span className={`cfw-badge ${k.revoked_at ? "sev-info" : "sev-low"}`}>{k.revoked_at ? "revoked" : "active"}</span></td>
                    <td>{!k.revoked_at && perms.apikeys && <button onClick={() => revokeKey(k.id)} disabled={busy === "k" + k.id} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]">{t("set.revoke")}</button>}</td>
                  </tr>
                ))}
                {keys.length === 0 && <tr><td colSpan={6} className="text-center text-xs text-slate-500">—</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "integrations" && (
        <div className="space-y-3">
          {PROVIDERS.map((p) => {
            const ig = integrations.find((x) => x.provider === p);
            if (!ig) return null;
            return (
              <div key={p} className="cfw-panel flex flex-wrap items-center justify-between gap-4 p-5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2"><span className="font-semibold text-slate-100">{t(`set.integration.${p}`)}</span><span className={`cfw-badge ${ig.status === "configured" ? "sev-low" : ig.status === "error" ? "sev-critical" : ig.status === "not_implemented" ? "sev-info" : "sev-medium"}`}>{ig.status}</span></div>
                  <p className="mt-1.5 max-w-2xl text-[12px] text-slate-400">{t(`set.integration.${p}_desc`)} {ig.detail}</p>
                  {ig.last_check_at && <p className="mt-1 text-[11px] text-slate-500">{fmtDate(ig.last_check_at)} · {ig.last_check_result}</p>}
                </div>
                {perms.integrations && (p === "webhook" || p === "slack") && ig.status !== "not_configured" && (
                  <button onClick={() => testIntegration(p)} disabled={busy === "ig" + p} className="cfw-btn cfw-btn-sm">{t("set.integration.test")}</button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {tab === "msp" && (
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("set.msp_access")}</h2>
          <p className="mt-1.5 text-[12px] text-slate-500">{t("set.msp_access_note")}</p>
          {mspList.length === 0 ? <p className="mt-4 text-sm text-slate-500">{t("set.msp_none")}</p> : (
            <div className="mt-4 space-y-2.5">
              {mspList.map((r) => (
                <div key={r.id} className="cfw-panel-soft flex flex-wrap items-center justify-between gap-3 p-3.5">
                  <div><div className="text-[13px] font-semibold text-slate-100">{r.name} <span className="cfw-mono text-[11px] text-slate-500">#{r.msp_org_id}</span></div><div className="mt-0.5 text-[11px] text-slate-500"><span className={`cfw-badge ${r.status === "active" ? "sev-low" : r.status === "pending" ? "sev-medium" : "sev-info"}`}>{t(`msp.status.${r.status}`)}</span> · {fmtDate(r.authorized_at)}</div></div>
                  <div className="flex gap-2">
                    {r.status === "pending" && perms.settings && <button onClick={() => mspAct(r.id, "approve")} disabled={busy === "msp" + r.id} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("set.msp_approve")}</button>}
                    {r.status !== "revoked" && perms.settings && <button onClick={() => mspAct(r.id, "revoke")} disabled={busy === "msp" + r.id} className="cfw-btn cfw-btn-sm cfw-btn-danger">{t("set.msp_revoke")}</button>}
                  </div>
                </div>
              ))}
            </div>
          )}
          <p className="mt-4 text-[11.5px] text-slate-500"><Link href={`/app/${orgId}/msp`} className="cfw-link">{t("msp.title")} →</Link></p>
        </div>
      )}

      {tab === "audit" && (
        <div className="cfw-panel cfw-table-wrap">
          {!perms.audit ? <div className="p-6 text-xs text-slate-500">{t("error.forbidden")}</div> : (
            <table className="cfw-table">
              <thead><tr><th>{t("common.date")}</th><th>Actor</th><th>{t("common.actions")}</th><th>Entity</th><th>IP</th></tr></thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(a.created_at)}</td>
                    <td className="text-[12px] text-slate-300">{a.actor || a.actor_email || "system"}</td>
                    <td className="cfw-mono text-[11.5px] text-cyan-200">{a.action}</td>
                    <td className="text-[11.5px] text-slate-400">{a.entity_type}{a.entity_id ? ` #${a.entity_id}` : ""}</td>
                    <td className="cfw-mono text-[11px] text-slate-500">{a.ip || "—"}</td>
                  </tr>
                ))}
                {audit.length === 0 && <tr><td colSpan={5} className="text-center text-xs text-slate-500">—</td></tr>}
              </tbody>
            </table>
          )}
        </div>
      )}
      <p className="text-[11px] text-slate-600">{locale.toUpperCase()} · {t("set.kill_note")}</p>
    </div>
  );
}
