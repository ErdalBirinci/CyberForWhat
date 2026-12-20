"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Bell, CheckCheck } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate, useOrgId } from "@/components/org/ui";

type Notif = { id: number; type: string; title: string; body: string | null; severity: string; read_at: string | null; created_at: string };
type Pref = { event_type: string; in_app: number; email: number };

export default function NotificationsPage() {
  const orgId = useOrgId();
  const { t } = useLocale();
  const [items, setItems] = useState<Notif[]>([]);
  const [types, setTypes] = useState<string[]>([]);
  const [prefs, setPrefs] = useState<Record<string, { in_app: boolean; email: boolean }>>({});
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    const r = await api<{ notifications: Notif[]; prefs: Pref[]; types: string[] }>(`/api/orgs/${orgId}/notifications`);
    if (!r.ok) return;
    setItems(r.data.notifications); setTypes(r.data.types);
    const p: Record<string, { in_app: boolean; email: boolean }> = {};
    for (const ty of r.data.types) {
      const row = r.data.prefs.find((x) => x.event_type === ty);
      p[ty] = { in_app: row ? !!row.in_app : true, email: row ? !!row.email : true };
    }
    setPrefs(p);
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const markAll = async () => { setBusy(true); const r = await api(`/api/orgs/${orgId}/notifications`, "PATCH", { all: true }); setBusy(false); if (r.ok) load(); };
  const mark = async (id: number) => { const r = await api(`/api/orgs/${orgId}/notifications`, "PATCH", { id }); if (r.ok) load(); };
  const savePrefs = async () => {
    setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/notifications`, "PATCH", { prefs: types.map((ty) => ({ event_type: ty, in_app: prefs[ty]?.in_app ?? true, email: prefs[ty]?.email ?? true })) });
    setBusy(false);
    setMsg(r.ok ? { kind: "ok", text: t("common.saved") } : { kind: "err", text: r.data.error || t("error.generic") });
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("notif.title")} sub={t("notif.subtitle")} icon={Bell}
        actions={<button onClick={markAll} disabled={busy} className="cfw-btn cfw-btn-sm"><CheckCheck size={14} /> {t("notif.mark_all")}</button>} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}

      <div className="cfw-panel overflow-hidden">
        {items.length === 0 ? <div className="p-8 text-center text-sm text-slate-500">{t("notif.no_notifications")}</div> : (
          <div className="divide-y divide-white/5">
            {items.map((n) => {
              const label = t(`notif.type.${n.type}`);
              return (
                <div key={n.id} className={`flex items-start justify-between gap-4 px-5 py-3.5 ${n.read_at ? "opacity-70" : ""}`}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      {!n.read_at && <span className="h-2 w-2 shrink-0 rounded-full bg-cyan-400" />}
                      <span className="text-[13px] font-semibold text-slate-100">{n.title}</span>
                      <span className={`cfw-badge sev-${n.severity}`}>{n.severity}</span>
                    </div>
                    {n.body && <p className="mt-1 text-[12.5px] leading-relaxed text-slate-400">{n.body}</p>}
                    <div className="mt-1 text-[10.5px] text-slate-500">{label.startsWith("notif.type.") ? n.type : label} · {fmtDate(n.created_at)}</div>
                  </div>
                  {!n.read_at && <button onClick={() => mark(n.id)} className="cfw-btn cfw-btn-sm shrink-0 !px-2 !py-1 !text-[11px]">{t("notif.mark_read")}</button>}
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="cfw-panel p-5">
        <h2 className="cfw-h3">{t("notif.prefs")}</h2>
        <p className="mt-1.5 text-[11.5px] text-slate-500">{t("notif.email_unconfigured")}</p>
        <div className="cfw-table-wrap mt-4">
          <table className="cfw-table">
            <thead><tr><th>Event</th><th>{t("notif.prefs_inapp")}</th><th>{t("notif.prefs_email")}</th></tr></thead>
            <tbody>
              {types.map((ty) => {
                const label = t(`notif.type.${ty}`);
                return (
                  <tr key={ty}>
                    <td className="text-[12.5px] text-slate-200">{label.startsWith("notif.type.") ? ty : label}</td>
                    <td><input type="checkbox" checked={prefs[ty]?.in_app ?? true} onChange={(e) => setPrefs({ ...prefs, [ty]: { ...(prefs[ty] || { email: true }), in_app: e.target.checked } })} aria-label={`${ty} in-app`} /></td>
                    <td><input type="checkbox" checked={prefs[ty]?.email ?? true} onChange={(e) => setPrefs({ ...prefs, [ty]: { ...(prefs[ty] || { in_app: true }), email: e.target.checked } })} aria-label={`${ty} email`} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <button onClick={savePrefs} disabled={busy} className="cfw-btn cfw-btn-primary mt-4">{busy ? t("common.loading") : t("common.save")}</button>
      </div>
    </div>
  );
}
