"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Building2, Plus } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate, useOrgId } from "@/components/org/ui";

type Rel = { id: number; customer_org_id?: number; msp_org_id?: number; name: string; status: string; created_at: string; authorized_at: string | null };

export default function MspPage() {
  const orgId = useOrgId();
  const { t } = useLocale();
  const [asMsp, setAsMsp] = useState<Rel[]>([]);
  const [asCustomer, setAsCustomer] = useState<Rel[]>([]);
  const [entitled, setEntitled] = useState(true);
  const [cid, setCid] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    const r = await api<{ asMsp: Rel[]; asCustomer: Rel[]; entitled: boolean }>(`/api/orgs/${orgId}/msp`);
    if (!r.ok) return;
    setAsMsp(r.data.asMsp); setAsCustomer(r.data.asCustomer); setEntitled(r.data.entitled);
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const request = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/msp`, "POST", { customerOrgId: Number(cid) });
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    setCid(""); setMsg({ kind: "ok", text: r.data.message || t("common.saved") }); load();
  };
  const act = async (id: number, action: "approve" | "revoke") => {
    setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/msp/${id}`, "PATCH", { action });
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("msp.title")} sub={t("msp.subtitle")} icon={Building2} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
      {!entitled && <div className="cfw-panel border-amber-400/30 p-4 text-[13px] text-amber-100">{t("msp.plan_note")}</div>}
      <p className="text-[12px] text-slate-500">{t("msp.approve_note")}</p>

      {entitled && (
        <form onSubmit={request} className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("msp.add_customer")}</h2>
          <p className="mt-1.5 text-[11.5px] text-slate-500">{t("msp.link_hint")}</p>
          <div className="mt-3 flex flex-col gap-3 sm:flex-row">
            <input className="cfw-input sm:max-w-[240px]" type="number" min={1} placeholder={t("msp.customer_id")} value={cid} onChange={(e) => setCid(e.target.value)} required aria-label={t("msp.customer_id")} />
            <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary"><Plus size={15} /> {t("msp.add_customer")}</button>
          </div>
        </form>
      )}

      <div className="cfw-panel overflow-hidden">
        <div className="border-b border-white/5 px-5 py-3.5"><h2 className="cfw-h3">{t("msp.customers")} ({asMsp.length})</h2></div>
        {asMsp.length === 0 ? <div className="p-6 text-xs text-slate-500">{t("msp.no_customers")}</div> : (
          <div className="cfw-table-wrap"><table className="cfw-table">
            <thead><tr><th>{t("common.organization")}</th><th>ID</th><th>{t("msp.relationship")}</th><th>{t("common.created")}</th><th>{t("common.actions")}</th></tr></thead>
            <tbody>
              {asMsp.map((r) => (
                <tr key={r.id}>
                  <td className="text-slate-100">{r.name}</td>
                  <td className="cfw-mono text-[11px] text-slate-400">#{r.customer_org_id}</td>
                  <td><span className={`cfw-badge ${r.status === "active" ? "sev-low" : r.status === "pending" ? "sev-medium" : "sev-info"}`}>{t(`msp.status.${r.status}`)}</span></td>
                  <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(r.authorized_at || r.created_at)}</td>
                  <td>
                    <div className="flex gap-1.5">
                      {r.status === "active" && <Link href={`/app/${r.customer_org_id}`} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("msp.open")}</Link>}
                      {r.status !== "revoked" && <button onClick={() => act(r.id, "revoke")} disabled={busy} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]">{t("msp.revoke")}</button>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>

      <div className="cfw-panel overflow-hidden">
        <div className="border-b border-white/5 px-5 py-3.5"><h2 className="cfw-h3">{t("msp.linked")} ({asCustomer.length})</h2></div>
        {asCustomer.length === 0 ? <div className="p-6 text-xs text-slate-500">{t("msp.no_customers")}</div> : (
          <div className="divide-y divide-white/5">
            {asCustomer.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
                <div>
                  <div className="text-[13px] font-semibold text-slate-100">{r.name} <span className="cfw-mono text-[11px] text-slate-500">#{r.msp_org_id}</span></div>
                  <div className="mt-0.5 text-[11px] text-slate-500">{t("msp.relationship")}: <span className={`cfw-badge ${r.status === "active" ? "sev-low" : r.status === "pending" ? "sev-medium" : "sev-info"}`}>{t(`msp.status.${r.status}`)}</span> · {fmtDate(r.authorized_at || r.created_at)}</div>
                </div>
                <div className="flex gap-2">
                  {r.status === "pending" && <button onClick={() => act(r.id, "approve")} disabled={busy} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("msp.approve_note")}</button>}
                  {r.status !== "revoked" && <button onClick={() => act(r.id, "revoke")} disabled={busy} className="cfw-btn cfw-btn-sm cfw-btn-danger">{t("msp.revoke")}</button>}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
