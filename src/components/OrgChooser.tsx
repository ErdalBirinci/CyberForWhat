"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Building2, Plus, ShieldCheck, LogOut, ArrowRight } from "lucide-react";
import { useLocale, LocaleSwitcher } from "./LocaleProvider";

export default function OrgChooser({ orgs, user }: { orgs: { id: number; name: string; role: string; is_demo: number; plan_id: string | null }[]; user: { name: string; email: string } }) {
  const { t } = useLocale();
  const router = useRouter();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const create = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr("");
    try {
      const res = await fetch("/api/orgs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name }) });
      const j = await res.json();
      if (!res.ok) { setErr(j.error || t("error.generic")); return; }
      router.push(`/app/${j.orgId}/onboarding`);
      router.refresh();
    } catch { setErr(t("error.network")); } finally { setBusy(false); }
  };
  const logout = async () => { await fetch("/api/auth/logout", { method: "POST" }); router.push("/"); router.refresh(); };

  return (
    <div className="min-h-screen">
      <header className="flex items-center justify-between px-6 py-5">
        <Link href="/" className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20"><ShieldCheck size={19} className="text-cyan-300" /></span>
          <span className="text-[1.05rem] font-bold tracking-tight text-white">CyberFor<span className="text-cyan-300">What</span></span>
        </Link>
        <div className="flex items-center gap-3">
          <LocaleSwitcher />
          <span className="hidden text-xs text-slate-400 sm:inline">{user.name} · {user.email}</span>
          <button onClick={logout} className="cfw-btn cfw-btn-sm"><LogOut size={14} /> {t("nav.sign_out")}</button>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-6 py-10">
        <span className="cfw-eyebrow">{t("common.organization")}</span>
        <h1 className="cfw-h2 mt-3">{t("app.nav.switch_org")}</h1>

        <div className="mt-8 grid gap-3">
          {orgs.map((o) => (
            <Link key={o.id} href={`/app/${o.id}`} className="cfw-panel flex items-center justify-between gap-4 p-5 transition hover:border-cyan-400/35">
              <div className="flex items-center gap-3">
                <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/25 bg-cyan-400/10 text-cyan-300"><Building2 size={18} /></span>
                <div>
                  <div className="font-semibold text-slate-100">{o.name} {o.is_demo ? <span className="cfw-badge sev-medium ml-1">DEMO</span> : null}</div>
                  <div className="text-xs text-slate-500">{t(`role.${o.role}`)} · {t("app.nav.plan")}: {o.plan_id || "starter"}</div>
                </div>
              </div>
              <ArrowRight size={17} className="text-cyan-300" />
            </Link>
          ))}
        </div>

        <form onSubmit={create} className="cfw-panel mt-8 p-6">
          <h2 className="cfw-h3 flex items-center gap-2"><Plus size={16} className="text-cyan-300" /> {t("app.nav.create_org")}</h2>
          <div className="mt-4 flex flex-col gap-3 sm:flex-row">
            <input className="cfw-input flex-1" placeholder={t("auth.company")} value={name} onChange={(e) => setName(e.target.value)} required minLength={2} aria-label={t("auth.company")} />
            <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary">{busy ? t("common.loading") : t("common.create")}</button>
          </div>
          {err && <p className="mt-3 text-sm text-rose-300">{err}</p>}
        </form>
      </main>
    </div>
  );
}
