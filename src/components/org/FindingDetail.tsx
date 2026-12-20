"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, ClipboardList, MessageSquare, ShieldCheck, Wrench } from "lucide-react";
import { useLocale } from "@/components/LocaleProvider";
import { api, fmtDate } from "./ui";

type Finding = {
  id: number; title: string; description: string; severity: string; confidence: string; category: string; code: string; status: string;
  asset_label: string | null; business_impact: string | null; technical_impact: string | null; exploitability: string | null; evidence: string | null;
  remediation: string | null; remediation_steps: string[]; references: string[]; cvss_json: string | null; risk_score: number; risk_reason: string | null;
  owner_user_id: number | null; due_date: string | null; fingerprint: string; first_detected: string; last_observed: string; resolved_at: string | null; scan_job_id: number | null;
};
type Task = { id: number; title: string; description: string | null; assignee_name: string | null; team: string | null; priority: string; due_date: string | null; status: string; created_at: string; completed_at: string | null };
type Detail = {
  finding: Finding;
  evidence: { id: number; kind: string | null; label: string | null; data_json: string; created_at: string }[];
  comments: { id: number; body: string; created_at: string; user_name: string | null }[];
  history: { id: number; action: string; detail: string | null; created_at: string; user_name: string | null }[];
  verifications: { id: number; method: string; result: string; notes: string | null; created_at: string; verified_by_name: string | null }[];
  tasks: Task[];
  acceptances: { id: number; justification: string; expires_at: string | null; created_at: string; revoked_at: string | null }[];
  members: { id: number; name: string }[];
};

export default function FindingDetail({ orgId, findingId, perms }: { orgId: number; findingId: number; perms: { canWrite: boolean; canAccept: boolean; canAssign: boolean } }) {
  const { t } = useLocale();
  const [d, setD] = useState<Detail | null>(null);
  const [loadErr, setLoadErr] = useState("");
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [owner, setOwner] = useState("");
  const [comment, setComment] = useState("");
  const [justification, setJustification] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [verifyResult, setVerifyResult] = useState("confirmed_fixed");
  const [verifyNotes, setVerifyNotes] = useState("");
  const [task, setTask] = useState({ title: "", assigneeUserId: "", team: "", priority: "medium", dueDate: "", description: "" });
  const [tab, setTab] = useState<"remediation" | "evidence" | "tasks" | "history">("remediation");

  const load = useCallback(async () => {
    const r = await api<Detail>(`/api/orgs/${orgId}/findings/${findingId}`);
    if (!r.ok) { setLoadErr(r.data.error || t("error.generic")); return; }
    setD(r.data); setStatus(r.data.finding.status); setOwner(r.data.finding.owner_user_id ? String(r.data.finding.owner_user_id) : "");
  }, [orgId, findingId, t]);
  useEffect(() => { load(); }, [load]);

  const act = async (body: Record<string, unknown>, okText?: string) => {
    setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/findings/${findingId}`, "PATCH", body);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return false; }
    setMsg({ kind: "ok", text: okText || t("common.saved") });
    await load();
    return true;
  };
  const taskUpdate = async (id: number, body: Record<string, unknown>) => {
    setBusy(true); setMsg(null);
    const r = await api(`/api/orgs/${orgId}/tasks/${id}`, "PATCH", body);
    setBusy(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.data.error || t("error.generic") }); return; }
    setMsg({ kind: "ok", text: t("common.saved") }); await load();
  };

  if (loadErr) return <div className="cfw-panel border-rose-400/40 p-6 text-sm text-rose-200">{loadErr}</div>;
  if (!d) return <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("common.loading")}</div>;
  const f = d.finding;
  const activeAcceptance = d.acceptances.find((a) => !a.revoked_at);
  const base = `/app/${orgId}/findings`;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
        <Link href={base} className="hover:text-cyan-200">← {t("findings.title")}</Link>
        {f.scan_job_id ? <Link href={`/app/${orgId}/scans/${f.scan_job_id}`} className="cfw-link">#{f.scan_job_id}</Link> : null}
      </div>

      <div className="cfw-panel p-6">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`cfw-badge sev-${f.severity}`}>{t(`sev.${f.severity}`)}</span>
          <span className="cfw-chip !text-[11px]">{t(`fstatus.${f.status}`)}</span>
          <span className="cfw-chip !text-[11px]">{t(`cat.${f.category}`)}</span>
          <span className="cfw-chip !text-[11px]">{t("common.confidence")}: {f.confidence}</span>
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-white">{f.title}</h1>
        <p className="mt-2 max-w-4xl text-[14px] leading-relaxed text-slate-300">{f.description}</p>
        <div className="mt-5 grid gap-3 text-[12px] sm:grid-cols-2 lg:grid-cols-4">
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("common.asset")}</div><div className="cfw-mono mt-1 break-all text-slate-200">{f.asset_label || "—"}</div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("common.risk_score")}</div><div className="mt-1 flex items-baseline gap-2"><span className="text-xl font-bold text-white">{f.risk_score.toFixed(1)}</span><span className="text-[10.5px] text-slate-500">/ 100</span></div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("findings.first_detected")}</div><div className="cfw-mono mt-1 text-slate-200">{fmtDate(f.first_detected)}</div><div className="text-slate-500">{t("findings.last_observed")}: {fmtDate(f.last_observed)}</div></div>
          <div className="cfw-panel-soft p-3"><div className="text-slate-500">{t("findings.detection_source")}</div><div className="mt-1 text-slate-200">{f.scan_job_id ? `scan #${f.scan_job_id}` : "—"}</div><div className="cfw-mono mt-0.5 truncate text-[10px] text-slate-500">fp {f.fingerprint}</div></div>
        </div>
        {f.risk_reason && (
          <div className="mt-4 rounded-xl border border-cyan-400/20 bg-cyan-400/5 p-4">
            <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-cyan-300">{t("findings.risk_reason")}</div>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-slate-300">{f.risk_reason}</p>
            {f.cvss_json && <p className="mt-2 text-[11px] text-slate-500">{t("findings.cvss_note")}: <span className="cfw-mono">{f.cvss_json}</span></p>}
          </div>
        )}
        <div className="mt-4 grid gap-3 md:grid-cols-3">
          {f.business_impact && <div className="cfw-panel-soft p-4"><div className="text-[11px] font-bold uppercase tracking-[0.12em] text-slate-400">{t("findings.business_impact")}</div><p className="mt-1.5 text-[12.5px] leading-relaxed text-slate-300">{f.business_impact}</p></div>}
          {f.technical_impact && <div className="cfw-panel-soft p-4"><div className="text-[11px] font-bold uppercase tracking-[0.12em] text-slate-400">{t("findings.technical_impact")}</div><p className="mt-1.5 text-[12.5px] leading-relaxed text-slate-300">{f.technical_impact}</p></div>}
          {f.exploitability && <div className="cfw-panel-soft p-4"><div className="text-[11px] font-bold uppercase tracking-[0.12em] text-slate-400">{t("findings.exploitability")}</div><p className="mt-1.5 text-[12.5px] leading-relaxed text-slate-300">{f.exploitability}</p></div>}
        </div>
      </div>

      {msg && <div className={`rounded-xl border px-4 py-3 text-[13px] ${msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-rose-400/40 bg-rose-400/10 text-rose-200"}`} role="status">{msg.text}</div>}

      <div className="grid gap-5 xl:grid-cols-[1.45fr_1fr]">
        <div className="space-y-5">
          <div className="cfw-panel overflow-hidden">
            <div className="flex flex-wrap gap-1 border-b border-white/5 p-3">
              {([["remediation", Wrench, t("findings.remediation")], ["evidence", AlertTriangle, t("common.evidence")], ["tasks", ClipboardList, `${t("findings.tasks")} (${d.tasks.length})`], ["history", MessageSquare, t("common.actions")]] as const).map(([k, I, label]) => {
                const Icon = I as React.ComponentType<{ size?: number }>;
                return (
                  <button key={k} onClick={() => setTab(k)} className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${tab === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}><Icon size={13} /> {label}</button>
                );
              })}
            </div>
            <div className="p-5">
              {tab === "remediation" && (
                <div className="space-y-4">
                  {f.remediation && <p className="whitespace-pre-line text-[13.5px] leading-relaxed text-slate-200">{f.remediation}</p>}
                  {f.remediation_steps.length > 0 && (
                    <div>
                      <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("findings.remediation_steps")}</div>
                      <ol className="mt-2 space-y-2">
                        {f.remediation_steps.map((s, i) => (
                          <li key={i} className="flex gap-3 text-[13px] leading-relaxed text-slate-300"><span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-400/15 text-[10.5px] font-bold text-cyan-200">{i + 1}</span><span>{s}</span></li>
                        ))}
                      </ol>
                    </div>
                  )}
                  {f.references.length > 0 && (
                    <div>
                      <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("findings.references")}</div>
                      <ul className="mt-2 space-y-1.5">
                        {f.references.map((r, i) => <li key={i} className="cfw-mono break-all text-[11.5px] text-cyan-200">{r}</li>)}
                      </ul>
                    </div>
                  )}
                  {!f.remediation && f.remediation_steps.length === 0 && <p className="text-xs text-slate-500">—</p>}
                </div>
              )}
              {tab === "evidence" && (
                <div className="space-y-3">
                  {f.evidence && <pre className="cfw-mono whitespace-pre-wrap break-words rounded-xl border border-white/10 bg-slate-950/70 p-4 text-[11.5px] leading-relaxed text-slate-200">{f.evidence}</pre>}
                  {d.evidence.map((e) => (
                    <div key={e.id} className="cfw-panel-soft p-3.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-400"><span className="font-semibold text-slate-300">{e.label || e.kind || "evidence"}</span><span className="cfw-mono">{fmtDate(e.created_at)}</span></div>
                      <pre className="cfw-mono mt-2 whitespace-pre-wrap break-words text-[11px] text-slate-300">{e.data_json}</pre>
                    </div>
                  ))}
                  {!f.evidence && d.evidence.length === 0 && <p className="text-xs text-slate-500">—</p>}
                </div>
              )}
              {tab === "tasks" && (
                <div className="space-y-4">
                  {d.tasks.length === 0 && <p className="text-xs text-slate-500">{t("findings.no_findings")}</p>}
                  {d.tasks.map((tk) => (
                    <div key={tk.id} className="cfw-panel-soft p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-[13px] font-semibold text-slate-100">#{tk.id} · {tk.title}</div>
                        <span className={`cfw-badge ${tk.status === "done" ? "sev-low" : tk.status === "cancelled" ? "sev-info" : tk.status === "in_progress" ? "sev-medium" : "sev-info"}`}>{tk.status}</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-slate-400">
                        <span>{t("findings.task_assignee")}: {tk.assignee_name || "—"}</span>
                        <span>{t("findings.task_team")}: {tk.team || "—"}</span>
                        <span>{t("findings.task_priority")}: {tk.priority}</span>
                        <span>{t("findings.task_due")}: {tk.due_date || "—"}</span>
                      </div>
                      {tk.description && <p className="mt-2 whitespace-pre-line text-[12.5px] text-slate-300">{tk.description}</p>}
                      {tk.status !== "done" && (perms.canAssign || perms.canWrite) && (
                        <div className="mt-3 flex gap-2">
                          {tk.status === "open" && <button onClick={() => taskUpdate(tk.id, { status: "in_progress" })} disabled={busy} className="cfw-btn cfw-btn-sm">Start</button>}
                          <button onClick={() => taskUpdate(tk.id, { status: "done" })} disabled={busy} className="cfw-btn cfw-btn-primary cfw-btn-sm"><CheckCircle2 size={13} /> {t("findings.complete_task")}</button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {tab === "history" && (
                <div className="space-y-5">
                  <div>
                    <div className="mb-2 text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("findings.comments")} ({d.comments.length})</div>
                    <div className="space-y-2.5">
                      {d.comments.map((c) => (
                        <div key={c.id} className="cfw-panel-soft p-3">
                          <div className="flex items-center justify-between text-[11px] text-slate-500"><span className="font-semibold text-slate-300">{c.user_name || "User"}</span><span className="cfw-mono">{fmtDate(c.created_at)}</span></div>
                          <p className="mt-1.5 whitespace-pre-line text-[13px] text-slate-200">{c.body}</p>
                        </div>
                      ))}
                      {d.comments.length === 0 && <p className="text-xs text-slate-500">—</p>}
                    </div>
                  </div>
                  <div>
                    <div className="mb-2 text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("findings.verification_history")} ({d.verifications.length})</div>
                    <div className="space-y-1.5">
                      {d.verifications.map((v) => (
                        <div key={v.id} className="text-[12px] text-slate-300"><span className="font-semibold text-slate-100">{v.result}</span> · {v.verified_by_name || "—"} · {fmtDate(v.created_at)}{v.notes ? ` — ${v.notes}` : ""}</div>
                      ))}
                      {d.verifications.length === 0 && <p className="text-xs text-slate-500">—</p>}
                    </div>
                  </div>
                  <div>
                    <div className="mb-2 text-[11px] font-bold uppercase tracking-[0.14em] text-slate-400">{t("common.actions")}</div>
                    <div className="space-y-1.5">
                      {d.history.map((h) => (
                        <div key={h.id} className="flex gap-2 text-[11.5px] text-slate-400"><span className="cfw-mono shrink-0 text-slate-500">{fmtDate(h.created_at)}</span><span className="text-slate-300">{h.user_name || "system"}</span><span>{h.action}{h.detail ? ` — ${h.detail}` : ""}</span></div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="cfw-panel p-5">
            <h2 className="cfw-h3 flex items-center gap-2"><MessageSquare size={15} className="text-cyan-300" /> {t("findings.add_comment")}</h2>
            <textarea className="cfw-input mt-3 min-h-[90px]" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={4000} aria-label={t("findings.add_comment")} />
            <button onClick={async () => { const ok = await act({ action: "comment", body: comment }); if (ok) setComment(""); }} disabled={busy || comment.trim().length < 2} className="cfw-btn cfw-btn-primary mt-3 cfw-btn-sm">{t("findings.add_comment")}</button>
          </div>
        </div>

        {/* Action sidebar */}
        <div className="space-y-5">
          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("findings.set_status")}</h2>
            <div className="mt-3 flex gap-2">
              <select className="cfw-select" value={status} onChange={(e) => setStatus(e.target.value)} disabled={!perms.canWrite} aria-label={t("findings.set_status")}>
                {["new", "open", "acknowledged", "in_progress", "mitigated", "resolved", "reopened", "false_positive"].map((s) => <option key={s} value={s}>{t(`fstatus.${s}`)}</option>)}
              </select>
              <button onClick={() => act({ action: "status", status })} disabled={busy || !perms.canWrite || status === f.status} className="cfw-btn cfw-btn-primary">{t("common.save")}</button>
            </div>
            <div className="mt-4">
              <label className="cfw-label" htmlFor="owner">{t("findings.assign_owner")}</label>
              <div className="flex gap-2">
                <select id="owner" className="cfw-select" value={owner} onChange={(e) => { setOwner(e.target.value); }} disabled={!perms.canAssign && !perms.canWrite} aria-label={t("findings.assign_owner")}>
                  <option value="">—</option>
                  {d.members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
                </select>
                <button onClick={() => act({ action: "assign", ownerUserId: owner ? Number(owner) : null })} disabled={busy || (!perms.canAssign && !perms.canWrite)} className="cfw-btn">{t("common.save")}</button>
              </div>
            </div>
            {f.due_date && <p className="mt-3 text-[11.5px] text-slate-500">{t("findings.due_date")}: {f.due_date}</p>}
          </div>

          <div className="cfw-panel p-5">
            <h2 className="cfw-h3 flex items-center gap-2"><ShieldCheck size={15} className="text-emerald-300" /> {t("findings.verify")}</h2>
            <p className="mt-1.5 text-[11.5px] text-slate-500">{t("findings.verify_note")}</p>
            <div className="mt-3 grid gap-2.5">
              <select className="cfw-select" value={verifyResult} onChange={(e) => setVerifyResult(e.target.value)} disabled={!perms.canWrite} aria-label={t("findings.verify")}>
                <option value="confirmed_fixed">{t("findings.remediate_evidence")}</option>
                <option value="remediated">mitigated</option>
                <option value="still_present">still_present</option>
              </select>
              <input className="cfw-input" placeholder={t("common.notes")} value={verifyNotes} onChange={(e) => setVerifyNotes(e.target.value)} disabled={!perms.canWrite} aria-label={t("common.notes")} />
              <button onClick={async () => { const ok = await act({ action: "verify", result: verifyResult, notes: verifyNotes }); if (ok) setVerifyNotes(""); }} disabled={busy || !perms.canWrite} className="cfw-btn cfw-btn-sm">{t("findings.verify")}</button>
            </div>
          </div>

          <div className="cfw-panel p-5">
            <h2 className="cfw-h3">{t("findings.accept_risk")}</h2>
            <p className="mt-1.5 text-[11.5px] text-slate-500">{t("findings.accept_note")}</p>
            {activeAcceptance ? (
              <div className="mt-3 rounded-xl border border-amber-400/25 bg-amber-400/5 p-3 text-[12px] text-amber-100">
                <div className="font-semibold">{t("fstatus.accepted_risk")}{activeAcceptance.expires_at ? ` · ${activeAcceptance.expires_at.slice(0, 10)}` : ""}</div>
                <p className="mt-1 text-amber-100/85">{activeAcceptance.justification}</p>
                {perms.canAccept && <button onClick={() => act({ action: "revoke_acceptance" })} disabled={busy} className="cfw-btn cfw-btn-sm mt-3">{t("set.revoke")}</button>}
              </div>
            ) : (
              <div className="mt-3 grid gap-2.5">
                <textarea className="cfw-input min-h-[80px]" placeholder={t("findings.accept_justification")} value={justification} onChange={(e) => setJustification(e.target.value)} disabled={!perms.canAccept} aria-label={t("findings.accept_justification")} />
                <input type="date" className="cfw-input" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} disabled={!perms.canAccept} aria-label={t("findings.accept_expires")} />
                <button onClick={async () => { const ok = await act({ action: "risk_accept", justification, expiresAt: expiresAt || undefined }); if (ok) { setJustification(""); setExpiresAt(""); } }} disabled={busy || !perms.canAccept || justification.trim().length < 10} className="cfw-btn cfw-btn-sm">{t("findings.accept_risk")}</button>
                <p className="text-[10.5px] text-slate-500">{t("findings.accept_expires")} · {t("findings.risk_bands")}</p>
              </div>
            )}
          </div>

          <div className="cfw-panel p-5">
            <h2 className="cfw-h3 flex items-center gap-2"><ClipboardList size={15} className="text-violet-300" /> {t("findings.create_task")}</h2>
            <div className="mt-3 grid gap-2.5">
              <input className="cfw-input" placeholder={t("findings.task_title")} value={task.title} onChange={(e) => setTask({ ...task, title: e.target.value })} disabled={!perms.canAssign} aria-label={t("findings.task_title")} />
              <div className="grid grid-cols-2 gap-2.5">
                <select className="cfw-select" value={task.assigneeUserId} onChange={(e) => setTask({ ...task, assigneeUserId: e.target.value })} disabled={!perms.canAssign} aria-label={t("findings.task_assignee")}>
                  <option value="">{t("findings.task_assignee")}</option>
                  {d.members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
                </select>
                <select className="cfw-select" value={task.priority} onChange={(e) => setTask({ ...task, priority: e.target.value })} disabled={!perms.canAssign} aria-label={t("findings.task_priority")}>
                  {["low", "medium", "high", "critical"].map((p) => <option key={p} value={p}>{t(`sev.${p === "medium" ? "medium" : p === "critical" ? "critical" : p === "high" ? "high" : "low"}`)}</option>)}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <input className="cfw-input" placeholder={t("findings.task_team")} value={task.team} onChange={(e) => setTask({ ...task, team: e.target.value })} disabled={!perms.canAssign} aria-label={t("findings.task_team")} />
                <input type="date" className="cfw-input" value={task.dueDate} onChange={(e) => setTask({ ...task, dueDate: e.target.value })} disabled={!perms.canAssign} aria-label={t("findings.task_due")} />
              </div>
              <button onClick={async () => { const ok = await act({ action: "task", title: task.title, assigneeUserId: task.assigneeUserId || null, team: task.team, priority: task.priority, dueDate: task.dueDate || undefined, description: task.description }, t("findings.task_created")); if (ok) { setTask({ title: "", assigneeUserId: "", team: "", priority: "medium", dueDate: "", description: "" }); setTab("tasks"); } }} disabled={busy || !perms.canAssign} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("findings.create_task")}</button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
