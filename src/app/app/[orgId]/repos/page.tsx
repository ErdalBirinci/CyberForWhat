"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Check, FolderGit2, Plus, Radar, Trash2 } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate, useOrgId } from "@/components/org/ui";

type Repo = { id: number; provider: string; url: string; status: string; verify_token?: string | null; verification_note: string | null; last_scanned_at: string | null; created_at: string };

export default function ReposPage() {
  const orgId = useOrgId();
  const router = useRouter();
  const { t } = useLocale();
  const [repos, setRepos] = useState<Repo[]>([]);
  const [entitled, setEntitled] = useState(true);
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    const r = await api<{ repos: Repo[]; entitled: boolean }>(`/api/orgs/${orgId}/repos`);
    if (r.ok) { setRepos(r.data.repos); setEntitled(r.data.entitled); }
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const add = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("add"); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/repos`, "POST", { url });
    setBusy(null);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    setUrl(""); load();
  };
  const act = async (id: number, action: "verify" | "scan") => {
    setBusy(action + id); setMsg(null);
    const r = await api<{ jobId?: number }>(`/api/orgs/${orgId}/repos/${id}`, "POST", { action });
    setBusy(null);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    if (action === "scan" && r.data.jobId) { router.push(`/app/${orgId}/scans/${r.data.jobId}`); return; }
    setMsg({ kind: r.data.ok ? "ok" : "err", text: r.data.message || t("common.saved") });
    load();
  };
  const remove = async (id: number) => {
    if (!confirm(t("common.confirm"))) return;
    setBusy("del" + id);
    const r = await api(`/api/orgs/${orgId}/repos/${id}`, "DELETE");
    setBusy(null);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("repos.title")} sub={t("repos.subtitle")} icon={FolderGit2} />
      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}
      {!entitled && <div className="cfw-panel border-amber-400/30 p-4 text-[13px] text-amber-100">{t("repos.plan_note")}</div>}
      {entitled && (
        <form onSubmit={add} className="cfw-panel p-5">
          <h2 className="cfw-h3">{t("repos.add")}</h2>
          <div className="mt-3 flex flex-col gap-3 sm:flex-row">
            <input className="cfw-input flex-1" placeholder="https://github.com/owner/repo" value={url} onChange={(e) => setUrl(e.target.value)} required aria-label={t("repos.url")} />
            <button type="submit" disabled={busy === "add"} className="cfw-btn cfw-btn-primary"><Plus size={15} /> {t("common.add")}</button>
          </div>
          <p className="mt-3 text-[11.5px] text-slate-500">{t("repos.note")}</p>
        </form>
      )}
      {repos.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("repos.no_repos")}</div> : repos.map((r) => (
        <div key={r.id} className="cfw-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="cfw-mono truncate text-[13px] text-slate-100">{r.url}</div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                <span className="cfw-chip !text-[10.5px]">{r.provider}</span>
                <span className={`cfw-badge ${r.status === "verified" ? "sev-low" : "sev-medium"}`}>{r.status}</span>
                <span>{t("repos.last_scanned")}: {fmtDate(r.last_scanned_at)}</span>
              </div>
              {r.verification_note && <p className="mt-1.5 text-[11.5px] text-slate-400">{r.verification_note}</p>}
            </div>
            <div className="flex flex-wrap gap-2">
              {r.status !== "verified" && <button onClick={() => act(r.id, "verify")} disabled={!!busy} className="cfw-btn cfw-btn-sm"><Check size={13} /> {busy === "verify" + r.id ? t("common.loading") : t("repos.verify")}</button>}
              {r.status === "verified" && entitled && <button onClick={() => act(r.id, "scan")} disabled={!!busy} className="cfw-btn cfw-btn-primary cfw-btn-sm"><Radar size={13} /> {t("repos.scan")}</button>}
              <button onClick={() => remove(r.id)} disabled={!!busy} className="cfw-btn cfw-btn-sm cfw-btn-danger"><Trash2 size={13} /></button>
            </div>
          </div>
          {r.status !== "verified" && r.verify_token && (
            <div className="mt-4 rounded-xl border border-cyan-400/20 bg-cyan-400/5 p-4 text-[12px] text-slate-300">
              <p>{t("repos.verify_hint")}</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <code className="cfw-mono rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5 text-cyan-100">.cyberforwhat-verify</code>
                <span className="text-slate-500">→</span>
                <code className="cfw-mono rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5 text-cyan-100">cfw-verify={r.verify_token}</code>
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
