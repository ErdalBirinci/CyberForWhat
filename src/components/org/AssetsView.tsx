"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Check, Copy, Globe, KeyRound, Network, Plus, Radar, ShieldCheck, Trash2, X } from "lucide-react";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate } from "./ui";

export type DomainRow = { id: number; domain: string; status: string; method: string; token: string; expires_at: string | null; verified_at: string | null; record_name: string; record_value: string };
export type RangeRow = { id: number; cidr: string; label: string | null; authorization_doc: string | null; status: string; expires_at: string | null; verified_at: string | null };
export type AssetRow = {
  id: number; asset_type: string; hostname: string | null; ip: string | null; port: number | null; protocol: string | null; service: string | null;
  ownership_status: string; scope_status: string; discovery_source: string | null; first_seen: string; last_seen: string; business_criticality: string; removed_at: string | null;
};

export default function AssetsView({ orgId, canWrite, canVerify, isDemo, initialDomains, initialRanges, assets, dkimSelectors }: {
  orgId: number; canWrite: boolean; canVerify: boolean; isDemo: boolean;
  initialDomains: DomainRow[]; initialRanges: RangeRow[]; assets: AssetRow[]; dkimSelectors: Record<string, string[]>;
}) {
  const { t } = useLocale();
  const router = useRouter();
  const [domains, setDomains] = useState(initialDomains);
  const [ranges, setRanges] = useState(initialRanges);
  const [tab, setTab] = useState<"inventory" | "domains" | "ipranges">(initialDomains.length === 0 && !isDemo ? "domains" : "inventory");
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [domainInput, setDomainInput] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "dns_cname" | "http">("dns_txt");
  const [cidr, setCidr] = useState("");
  const [cidrLabel, setCidrLabel] = useState("");
  const [cidrDoc, setCidrDoc] = useState("");
  const [q, setQ] = useState("");
  const [ftype, setFtype] = useState("");
  const [fstatus, setFstatus] = useState("");
  const [dkim, setDkim] = useState<Record<string, string>>(() => Object.fromEntries(initialDomains.filter((d) => d.status === "verified").map((d) => [d.domain, (dkimSelectors[d.domain] || []).join(", ")])));

  const flash = (kind: "ok" | "err", text: string) => { setMsg({ kind, text }); window.setTimeout(() => setMsg(null), 6000); };

  const filtered = useMemo(() => assets.filter((a) => {
    if (ftype && a.asset_type !== ftype) return false;
    if (fstatus && a.ownership_status !== fstatus) return false;
    if (q) { const s = `${a.hostname || ""} ${a.ip || ""} ${a.port || ""} ${a.service || ""}`.toLowerCase(); if (!s.includes(q.toLowerCase())) return false; }
    return true;
  }), [assets, q, ftype, fstatus]);

  const addDomain = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("domain");
    const r = await api<{ domain: DomainRow }>(`/api/orgs/${orgId}/domains`, "POST", { domain: domainInput, method });
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    setDomains((d) => [r.data.domain, ...d]); setDomainInput(""); flash("ok", t("common.saved")); router.refresh();
  };
  const verifyDomain = async (id: number) => {
    setBusy("verify-" + id);
    const r = await api<{ ok: boolean; message: string }>(`/api/orgs/${orgId}/domains/${id}`, "POST", {});
    setBusy(null);
    flash(r.data.ok ? "ok" : "err", r.data.message || r.data.error || t("error.generic"));
    const list = await api<{ domains: DomainRow[] }>(`/api/orgs/${orgId}/domains`);
    if (list.ok) setDomains(list.data.domains);
    router.refresh();
  };
  const removeDomain = async (id: number) => {
    if (!confirm(t("common.confirm"))) return;
    setBusy("del-" + id);
    const r = await api(`/api/orgs/${orgId}/domains/${id}`, "DELETE");
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    setDomains((d) => d.filter((x) => x.id !== id)); router.refresh();
  };
  const addRange = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("range");
    const r = await api<{ range: RangeRow }>(`/api/orgs/${orgId}/ip-ranges`, "POST", { cidr, label: cidrLabel, authorization_doc: cidrDoc });
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    setRanges((x) => [r.data.range, ...x]); setCidr(""); setCidrLabel(""); setCidrDoc(""); flash("ok", t("common.saved"));
  };
  const rangeAction = async (id: number, action: "approve" | "revoke" | "delete", doc?: string | null) => {
    setBusy(action + "-" + id);
    const r = action === "delete" ? await api(`/api/orgs/${orgId}/ip-ranges/${id}`, "DELETE") : await api(`/api/orgs/${orgId}/ip-ranges/${id}`, "PATCH", { action, authorization_doc: doc || undefined });
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    if (action === "delete") setRanges((x) => x.filter((y) => y.id !== id));
    else setRanges((x) => x.map((y) => y.id === id ? { ...y, status: action === "approve" ? "verified" : "revoked" } : y));
    if (r.data.message) flash("ok", r.data.message);
    router.refresh();
  };
  const assetPatch = async (id: number, body: Record<string, unknown>) => {
    setBusy("asset-" + id);
    const r = await api(`/api/orgs/${orgId}/assets/${id}`, "PATCH", body);
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    flash("ok", t("common.saved")); router.refresh();
  };
  const saveDkim = async (domain: string) => {
    setBusy("dkim-" + domain);
    const arr = (dkim[domain] || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const next = { ...dkimSelectors, [domain]: arr };
    const r = await api(`/api/orgs/${orgId}`, "PATCH", { settings: { dkim_selectors: next } });
    setBusy(null);
    if (!r.ok) { flash("err", r.data.error || t("error.generic")); return; }
    flash("ok", t("common.saved"));
  };

  const copy = async (text: string) => { try { await navigator.clipboard.writeText(text); flash("ok", t("common.copied")); } catch { /* clipboard unavailable */ } };
  const verifiedDomains = domains.filter((d) => d.status === "verified");

  return (
    <div className="space-y-5">
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
      {isDemo && <div className="rounded-xl border border-amber-400/30 bg-amber-400/10 px-4 py-3 text-[12.5px] text-amber-100">{t("common.demo_banner")}</div>}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
          {([["inventory", t("assets.assets_list")], ["domains", t("assets.verified_domains")], ["ipranges", t("assets.ip_ranges")]] as const).map(([k, label]) => (
            <button key={k} onClick={() => setTab(k)} className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${tab === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}>{label}</button>
          ))}
        </div>
        <Link href={`/app/${orgId}/assets/graph`} className="cfw-btn cfw-btn-sm"><Network size={14} /> {t("assets.graph")}</Link>
      </div>

      {tab === "inventory" && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <input className="cfw-input !w-auto min-w-[200px] flex-1" placeholder={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("common.search")} />
            <select className="cfw-select !w-auto" value={ftype} onChange={(e) => setFtype(e.target.value)} aria-label={t("assets.filter_type")}>
              <option value="">{t("assets.filter_type")}: {t("common.all")}</option>
              {["domain", "subdomain", "ip", "service", "repository"].map((x) => <option key={x} value={x}>{t(`atype.${x}`)}</option>)}
            </select>
            <select className="cfw-select !w-auto" value={fstatus} onChange={(e) => setFstatus(e.target.value)} aria-label={t("assets.filter_status")}>
              <option value="">{t("assets.filter_status")}: {t("common.all")}</option>
              {["verified", "pending", "out_of_scope", "rejected", "historical"].map((x) => <option key={x} value={x}>{t(`astatus.${x}`)}</option>)}
            </select>
          </div>
          {filtered.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("assets.no_assets")}</div> : (
            <div className="cfw-panel cfw-table-wrap">
              <table className="cfw-table">
                <thead><tr><th>{t("common.asset")}</th><th>{t("assets.filter_type")}</th><th>{t("assets.verification_status")}</th><th>{t("assets.scope")}</th><th>{t("assets.criticality")}</th><th>{t("assets.last_seen")}</th><th>{t("common.actions")}</th></tr></thead>
                <tbody>
                  {filtered.map((a) => {
                    const label = a.asset_type === "service" ? `${a.ip || a.hostname || ""}:${a.port || ""}${a.service ? " " + a.service : ""}` : a.asset_type === "ip" ? (a.ip || a.hostname || "") : (a.hostname || a.ip || "");
                    return (
                      <tr key={a.id}>
                        <td>
                          <div className="cfw-mono max-w-[260px] truncate text-[12px] text-slate-100">{label}</div>
                          <div className="mt-0.5 text-[10.5px] text-slate-500">{a.discovery_source || "—"} · {t("assets.first_seen")}: {fmtDate(a.first_seen)}</div>
                        </td>
                        <td><span className="cfw-chip !text-[10.5px]">{t(`atype.${a.asset_type}`)}</span></td>
                        <td><span className={`cfw-badge ${a.ownership_status === "verified" ? "sev-low" : a.ownership_status === "pending" ? "sev-medium" : "sev-info"}`}>{t(`astatus.${a.ownership_status}`)}</span></td>
                        <td className="text-[11.5px] text-slate-400">{a.scope_status === "in_scope" ? t("assets.scope") + ": in" : "out"}</td>
                        <td>
                          {canVerify && !["ip", "service"].includes(a.asset_type) ? (
                            <select className="cfw-select !w-auto !py-1 !text-[11.5px]" value={a.business_criticality} disabled={busy === "asset-" + a.id} onChange={(e) => assetPatch(a.id, { business_criticality: e.target.value })} aria-label={t("assets.criticality")}>
                              {["low", "medium", "high", "critical"].map((c) => <option key={c} value={c}>{t(`assets.crit.${c}`)}</option>)}
                            </select>
                          ) : <span className="text-[11.5px] text-slate-400">{t(`assets.crit.${a.business_criticality}`)}</span>}
                        </td>
                        <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(a.last_seen)}</td>
                        <td>
                          <div className="flex flex-wrap gap-1.5">
                            {a.ownership_status === "verified" && ["domain", "subdomain"].includes(a.asset_type) ? (
                              <Link href={`/app/${orgId}/scans?asset=${a.id}`} className="cfw-btn cfw-btn-primary cfw-btn-sm !px-2 !py-1 !text-[11px]"><Radar size={12} /> {t("assets.scan")}</Link>
                            ) : null}
                            {canVerify && ["domain", "subdomain"].includes(a.asset_type) && a.ownership_status === "pending" && (
                              <>
                                <button onClick={() => assetPatch(a.id, { ownership_status: "verified" })} disabled={busy === "asset-" + a.id} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]"><Check size={12} /> {t("assets.approve_asset")}</button>
                                <button onClick={() => assetPatch(a.id, { ownership_status: "rejected" })} disabled={busy === "asset-" + a.id} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]"><X size={12} /> {t("assets.reject_asset")}</button>
                              </>
                            )}
                            {canVerify && a.ownership_status === "verified" && ["domain", "subdomain"].includes(a.asset_type) && a.scope_status === "in_scope" && (
                              <button onClick={() => assetPatch(a.id, { scope_status: "out_of_scope" })} disabled={busy === "asset-" + a.id} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("assets.mark_out_of_scope")}</button>
                            )}
                            {canVerify && a.ownership_status === "out_of_scope" && (
                              <button onClick={() => assetPatch(a.id, { ownership_status: "verified" })} disabled={busy === "asset-" + a.id} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("assets.approve_asset")}</button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="text-[11.5px] text-slate-500">{t("assets.pending_note")}</p>
        </div>
      )}

      {tab === "domains" && (
        <div className="space-y-4">
          {!isDemo && canWrite && (
            <form onSubmit={addDomain} className="cfw-panel p-5">
              <h2 className="cfw-h3 flex items-center gap-2"><Globe size={16} className="text-cyan-300" /> {t("assets.add_domain")}</h2>
              <div className="mt-4 flex flex-col gap-3 md:flex-row">
                <input className="cfw-input flex-1" placeholder={t("assets.domain_placeholder")} value={domainInput} onChange={(e) => setDomainInput(e.target.value)} required aria-label={t("assets.add_domain")} />
                <select className="cfw-select md:w-[210px]" value={method} onChange={(e) => setMethod(e.target.value as typeof method)} aria-label={t("assets.method")}>
                  <option value="dns_txt">{t("assets.method.dns_txt")}</option>
                  <option value="dns_cname">{t("assets.method.dns_cname")}</option>
                  <option value="http">{t("assets.method.http")}</option>
                </select>
                <button type="submit" disabled={busy === "domain"} className="cfw-btn cfw-btn-primary"><Plus size={15} /> {t("common.add")}</button>
              </div>
              <p className="mt-3 text-[12px] text-slate-500">{t("onb.auth_note")}</p>
            </form>
          )}
          {domains.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("assets.no_assets")}</div> : domains.map((d) => (
            <div key={d.id} className="cfw-panel p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="cfw-mono text-[13.5px] font-semibold text-slate-100">{d.domain}</div>
                  <div className="mt-0.5 text-[11px] text-slate-500">{t("assets.method")}: {t(`assets.method.${d.method}`)} · {t("assets.verification_status")}: <span className={d.status === "verified" ? "text-emerald-300" : d.status === "pending" ? "text-amber-300" : "text-slate-400"}>{d.status}</span>{d.expires_at ? ` · ${t("assets.expires")}: ${fmtDate(d.expires_at)}` : ""}</div>
                </div>
                <div className="flex gap-2">
                  {!isDemo && d.status !== "verified" && canVerify && <button onClick={() => verifyDomain(d.id)} disabled={busy === "verify-" + d.id} className="cfw-btn cfw-btn-primary cfw-btn-sm"><ShieldCheck size={14} /> {busy === "verify-" + d.id ? t("common.loading") : t("assets.verify")}</button>}
                  {d.status !== "verified" && canWrite && <button onClick={() => removeDomain(d.id)} disabled={busy === "del-" + d.id} className="cfw-btn cfw-btn-sm cfw-btn-danger"><Trash2 size={13} /></button>}
                </div>
              </div>
              {d.status === "pending" && (
                <div className="mt-4 rounded-xl border border-cyan-400/20 bg-cyan-400/5 p-4">
                  <p className="text-[12.5px] text-slate-300">{t(`assets.instructions_${d.method === "http" ? "http" : d.method === "dns_cname" ? "cname" : "txt"}`, { domain: d.domain })}</p>
                  <div className="mt-3 grid gap-2 text-[12px] sm:grid-cols-[140px_1fr_auto] sm:items-center">
                    <span className="text-slate-500">Name</span>
                    <code className="cfw-mono break-all rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5 text-cyan-100">{d.method === "http" ? `https://${d.domain}/.well-known/cfw-verify.txt` : d.record_name}</code>
                    <button onClick={() => copy(d.record_name)} className="cfw-btn cfw-btn-sm !px-2" aria-label={t("common.copy")}><Copy size={13} /></button>
                  </div>
                  <div className="mt-2 grid gap-2 text-[12px] sm:grid-cols-[140px_1fr_auto] sm:items-center">
                    <span className="text-slate-500">{t("assets.record_value")}</span>
                    <code className="cfw-mono break-all rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5 text-cyan-100">{d.record_value}</code>
                    <button onClick={() => copy(d.record_value)} className="cfw-btn cfw-btn-sm !px-2" aria-label={t("common.copy")}><Copy size={13} /></button>
                  </div>
                </div>
              )}
            </div>
          ))}
          {verifiedDomains.length > 0 && canWrite && !isDemo && (
            <div className="cfw-panel p-5">
              <h2 className="cfw-h3 flex items-center gap-2"><KeyRound size={16} className="text-violet-300" /> {t("assets.dkim_selectors")}</h2>
              <p className="mt-1.5 text-[12px] text-slate-500">{t("assets.dkim_hint")}</p>
              <div className="mt-4 grid gap-3">
                {verifiedDomains.map((d) => (
                  <div key={d.id} className="flex flex-col gap-2 sm:flex-row sm:items-center">
                    <span className="cfw-mono w-56 shrink-0 text-[12px] text-slate-200">{d.domain}</span>
                    <input className="cfw-input flex-1" placeholder="selector1, google, k1" value={dkim[d.domain] || ""} onChange={(e) => setDkim({ ...dkim, [d.domain]: e.target.value })} aria-label={`DKIM ${d.domain}`} />
                    <button onClick={() => saveDkim(d.domain)} disabled={busy === "dkim-" + d.domain} className="cfw-btn cfw-btn-sm">{busy === "dkim-" + d.domain ? t("common.loading") : t("common.save")}</button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "ipranges" && (
        <div className="space-y-4">
          {canWrite && !isDemo && (
            <form onSubmit={addRange} className="cfw-panel p-5">
              <h2 className="cfw-h3">{t("assets.ip_range_add")}</h2>
              <p className="mt-1.5 text-[12px] text-slate-500">{t("assets.ip_range_hint")}</p>
              <div className="mt-4 grid gap-3 md:grid-cols-3">
                <input className="cfw-input" placeholder="203.0.113.0/28" value={cidr} onChange={(e) => setCidr(e.target.value)} required aria-label="CIDR" />
                <input className="cfw-input" placeholder={t("common.name")} value={cidrLabel} onChange={(e) => setCidrLabel(e.target.value)} aria-label={t("common.name")} />
                <input className="cfw-input" placeholder={t("assets.authorization_doc")} value={cidrDoc} onChange={(e) => setCidrDoc(e.target.value)} required aria-label={t("assets.authorization_doc")} />
              </div>
              <button type="submit" disabled={busy === "range"} className="cfw-btn cfw-btn-primary mt-4"><Plus size={15} /> {t("common.add")}</button>
            </form>
          )}
          {ranges.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("assets.no_cidrs")}</div> : (
            <div className="cfw-panel cfw-table-wrap">
              <table className="cfw-table">
                <thead><tr><th>CIDR</th><th>{t("common.name")}</th><th>{t("assets.authorization_doc")}</th><th>{t("common.status")}</th><th>{t("assets.expires")}</th><th>{t("common.actions")}</th></tr></thead>
                <tbody>
                  {ranges.map((r) => (
                    <tr key={r.id}>
                      <td className="cfw-mono text-slate-100">{r.cidr}</td>
                      <td className="text-slate-300">{r.label || "—"}</td>
                      <td className="max-w-[220px] truncate text-[11.5px] text-slate-400">{r.authorization_doc || "—"}</td>
                      <td><span className={`cfw-badge ${r.status === "verified" ? "sev-low" : r.status === "pending" ? "sev-medium" : "sev-info"}`}>{r.status}</span></td>
                      <td className="cfw-mono text-[11px] text-slate-400">{fmtDate(r.expires_at)}</td>
                      <td>
                        <div className="flex flex-wrap gap-1.5">
                          {r.status !== "verified" && canVerify && <button onClick={() => rangeAction(r.id, "approve", r.authorization_doc)} disabled={!!busy} className="cfw-btn cfw-btn-primary cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("common.approve")}</button>}
                          {r.status === "verified" && canVerify && <button onClick={() => rangeAction(r.id, "revoke")} disabled={!!busy} className="cfw-btn cfw-btn-sm !px-2 !py-1 !text-[11px]">{t("set.revoke")}</button>}
                          {canWrite && <button onClick={() => { if (confirm(t("common.confirm"))) rangeAction(r.id, "delete"); }} disabled={!!busy} className="cfw-btn cfw-btn-sm cfw-btn-danger !px-2 !py-1 !text-[11px]"><Trash2 size={12} /></button>}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
