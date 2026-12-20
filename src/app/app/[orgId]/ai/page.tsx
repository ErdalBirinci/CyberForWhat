"use client";

import React, { useState } from "react";
import { Bot, Play, Sparkles } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { useLocale } from "@/components/LocaleProvider";
import { api, useOrgId } from "@/components/org/ui";

const ACTIONS = ["summary", "prioritize", "ticket", "dns", "changes"] as const;

export default function AiPage() {
  const orgId = useOrgId();
  const { t, locale } = useLocale();
  const [action, setAction] = useState<(typeof ACTIONS)[number]>("summary");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ text: string; source: string; findingsUsed: number; eventsUsed: number; action: string } | null>(null);
  const [err, setErr] = useState("");

  const run = async () => {
    setBusy(true); setErr(""); setResult(null);
    const r = await api<{ text: string; source: string; findingsUsed: number; eventsUsed: number; action: string }>(`/api/orgs/${orgId}/ai`, "POST", { action, locale });
    setBusy(false);
    if (!r.ok) { setErr(r.data.error || t("error.generic")); return; }
    setResult(r.data);
  };

  return (
    <div className="space-y-5">
      <PageHeader title={t("ai.title")} sub={t("ai.subtitle")} icon={Bot} />
      <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
        <div className="space-y-4">
          <div className="cfw-panel p-5">
            <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("ai.run")}</div>
            <div className="mt-3 grid gap-2">
              {ACTIONS.map((a) => (
                <button key={a} onClick={() => setAction(a)} className={`cfw-btn w-full justify-start ${action === a ? "cfw-btn-primary" : ""}`}>{t(`ai.action.${a}`)}</button>
              ))}
            </div>
            <button onClick={run} disabled={busy} className="cfw-btn cfw-btn-primary mt-4 w-full"><Play size={15} /> {busy ? t("common.loading") : t("ai.run")}</button>
          </div>
          <div className="cfw-panel p-5 text-[11.5px] leading-relaxed text-slate-400">
            <div className="flex items-center gap-2 text-cyan-300"><Sparkles size={13} /> {t("ai.labels_note")}</div>
            <p className="mt-2">{t("ai.requires_approval")}</p>
            <p className="mt-2">{t("ai.plan_note")}</p>
            <p className="mt-2">{t("ai.external_note")}</p>
            <p className="mt-2">{t("ai.disabled")}</p>
          </div>
        </div>
        <div className="cfw-panel p-6">
          <div className="flex items-center justify-between">
            <h2 className="cfw-h3">{t("ai.output")}</h2>
            {result && <span className="cfw-chip !text-[10.5px]">{result.source === "external_ai" ? t("ai.external_note") : t("ai.local_note")}</span>}
          </div>
          {err && <div className="mt-4 rounded-xl border border-rose-400/40 bg-rose-400/10 px-4 py-3 text-[13px] text-rose-200">{err}</div>}
          {!result && !err && <p className="mt-4 text-sm text-slate-500">{t("ai.findings_used")}: 0 · {t("ai.subtitle")}</p>}
          {result && (
            <>
              <div className="mt-4 flex flex-wrap gap-2 text-[11px] text-slate-400">
                <span className="cfw-chip !text-[10.5px]">{t("ai.findings_used")}: {result.findingsUsed}</span>
                <span className="cfw-chip !text-[10.5px]">{t("mon.events")}: {result.eventsUsed}</span>
              </div>
              <pre className="mt-4 whitespace-pre-wrap break-words font-sans text-[13.5px] leading-relaxed text-slate-200">{result.text}</pre>
              <p className="mt-4 border-t border-white/5 pt-3 text-[11px] text-slate-500">{t("ai.requires_approval")}</p>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
