"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Check, ListChecks, ShieldCheck } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, useOrgId } from "@/components/org/ui";

type Progress = { currentStep: number; completed: number[] };
const STEP_LINKS: Record<number, { tab: string; href: string }> = {
  1: { tab: "auth", href: "/login" },
  2: { tab: "assets", href: "/app" },
  3: { tab: "settings", href: "settings" },
  4: { tab: "assets", href: "assets" },
  5: { tab: "assets", href: "assets" },
  6: { tab: "assets", href: "assets" },
  7: { tab: "assets", href: "assets" },
  8: { tab: "scans", href: "scans" },
  9: { tab: "monitoring", href: "monitoring" },
  10: { tab: "scans", href: "scans" },
  11: { tab: "findings", href: "findings" },
  12: { tab: "findings", href: "findings" },
  13: { tab: "reports", href: "reports" },
};

export default function OnboardingPage() {
  const orgId = useOrgId();
  const { t } = useLocale();
  const [progress, setProgress] = useState<Progress>({ currentStep: 1, completed: [] });
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const load = useCallback(async () => {
    const r = await api<Progress>(`/api/orgs/${orgId}/onboarding`);
    if (r.ok) setProgress({ currentStep: r.data.currentStep, completed: r.data.completed });
    setLoaded(true);
  }, [orgId]);
  useEffect(() => { load(); }, [load]);

  const save = async (completed: number[]) => {
    setBusy(true);
    const nextStep = Math.max(1, Math.min(13, completed.length >= 13 ? 13 : ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13].find((n) => !completed.includes(n)) || 13)));
    const r = await api(`/api/orgs/${orgId}/onboarding`, "PUT", { currentStep: nextStep, completed });
    setBusy(false);
    if (r.ok) { setProgress({ currentStep: nextStep, completed }); setMsg(t("onb.saved_note")); window.setTimeout(() => setMsg(""), 3500); }
  };
  const toggle = (n: number) => {
    const completed = progress.completed.includes(n) ? progress.completed.filter((x) => x !== n) : [...progress.completed, n].sort((a, b) => a - b);
    save(completed);
  };
  const pct = Math.round((progress.completed.length / 13) * 100);

  return (
    <div className="space-y-5">
      <PageHeader title={t("onb.title")} sub={t("onb.subtitle")} icon={ListChecks} />
      {msg && <div className="rounded-xl border border-emerald-400/40 bg-emerald-400/10 px-4 py-3 text-[13px] text-emerald-200" role="status">{msg}</div>}
      <div className="cfw-panel border-cyan-400/25 p-4 text-[12.5px] leading-relaxed text-cyan-50">
        <div className="flex items-start gap-2.5"><ShieldCheck size={16} className="mt-0.5 shrink-0 text-cyan-300" /> <span>{t("onb.auth_note")}</span></div>
      </div>
      <div className="cfw-panel p-5">
        <div className="flex items-center justify-between text-[12px] text-slate-400"><span>{t("onb.progress", { n: progress.currentStep })}</span><span>{progress.completed.length} / 13 · {pct}%</span></div>
        <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800"><div className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-violet-400 transition-all" style={{ width: `${pct}%` }} /></div>
        <p className="mt-2 text-[11.5px] text-slate-500">{t("onb.saved_note")}</p>
      </div>

      {!loaded ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("common.loading")}</div> : (
        <div className="grid gap-3">
          {Array.from({ length: 13 }, (_, i) => i + 1).map((n) => {
            const done = progress.completed.includes(n);
            const link = STEP_LINKS[n];
            const href = link.href.startsWith("/") ? link.href : `/app/${orgId}/${link.href}`;
            const tabLabel = link.tab === "auth" ? t("auth.login_title") : t(`app.nav.${link.tab}`);
            return (
              <div key={n} className={`cfw-panel flex flex-wrap items-center justify-between gap-3 p-4 ${done ? "border-emerald-400/25" : ""}`}>
                <div className="flex items-center gap-3">
                  <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-[12px] font-bold ${done ? "bg-emerald-400/20 text-emerald-200" : "border border-white/15 text-slate-400"}`}>{done ? <Check size={15} /> : n}</span>
                  <div>
                    <div className="text-[13.5px] font-semibold text-slate-100">{t(`onb.step${n}`)}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500">{t("onb.mark_done")} → {tabLabel}</div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Link href={href} className="cfw-btn cfw-btn-sm">{t("onb.go")} {tabLabel}</Link>
                  <button onClick={() => toggle(n)} disabled={busy} className={`cfw-btn cfw-btn-sm ${done ? "" : "cfw-btn-primary"}`}>{done ? t("common.cancel") : t("onb.mark_done")}</button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
