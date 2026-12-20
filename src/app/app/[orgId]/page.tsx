import Link from "next/link";
import { Activity, AlertTriangle, ArrowRight, BadgeCheck, BellRing, FileText, Gauge, Radar, ShieldAlert, ShieldCheck } from "lucide-react";
import { requirePageOrg, logPageAccess } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";
import { all, get } from "@/lib/db";
import { computePosture } from "@/lib/scoring";
import { CategoryDonut, NewResolvedBar, SeverityBar, TrendArea } from "@/components/DashboardCharts";
import { PageHeader } from "@/components/PageHeader";
import { getOrgPlan } from "@/lib/plans";

export const dynamic = "force-dynamic";

export default async function DashboardPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId: orgIdStr } = await params;
  const orgId = Number(orgIdStr);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "assets.read");
  const { t, locale } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND is_demo = 0";
  const orgIdClause = `org_id = ${Number(orgId)}`;

  const posture = computePosture(orgId);
  const totalAssets = get<{ c: number }>(`SELECT COUNT(*) AS c FROM assets WHERE ${orgIdClause}${demo} AND removed_at IS NULL AND ownership_status != 'rejected'`)?.c ?? 0;
  const verifiedAssets = get<{ c: number }>(`SELECT COUNT(*) AS c FROM assets WHERE ${orgIdClause}${demo} AND removed_at IS NULL AND ownership_status = 'verified'`)?.c ?? 0;
  const exposedServices = get<{ c: number }>(`SELECT COUNT(*) AS c FROM assets WHERE ${orgIdClause}${demo} AND asset_type = 'service' AND removed_at IS NULL`)?.c ?? 0;
  const criticalOpen = get<{ c: number }>(`SELECT COUNT(*) AS c FROM findings WHERE ${orgIdClause}${demo} AND status NOT IN ('resolved','false_positive','accepted_risk','mitigated') AND severity = 'critical'`)?.c ?? 0;
  const highOpen = get<{ c: number }>(`SELECT COUNT(*) AS c FROM findings WHERE ${orgIdClause}${demo} AND status NOT IN ('resolved','false_positive','accepted_risk','mitigated') AND severity = 'high'`)?.c ?? 0;
  const nowIso = new Date().toISOString();
  const in30 = new Date(Date.now() + 30 * 86400000).toISOString();
  const expiringCerts = get<{ c: number }>(`SELECT COUNT(*) AS c FROM certificates WHERE ${orgIdClause} AND valid_to IS NOT NULL AND valid_to <= ? AND valid_to >= ?`, in30, nowIso)?.c ?? 0;
  const newAssets7 = get<{ c: number }>(`SELECT COUNT(*) AS c FROM assets WHERE ${orgIdClause}${demo} AND removed_at IS NULL AND first_seen >= ?`, new Date(Date.now() - 7 * 86400000).toISOString())?.c ?? 0;
  const resolvedFindings = get<{ c: number }>(`SELECT COUNT(*) AS c FROM findings WHERE ${orgIdClause}${demo} AND status IN ('resolved','mitigated')`)?.c ?? 0;
  const dnsEmailOpen = (posture.breakdown.find((b) => b.key === "dns")?.counts || {}) as Record<string, number>;
  const emailCounts = (posture.breakdown.find((b) => b.key === "email")?.counts || {}) as Record<string, number>;
  const dnsIssues = ["critical", "high", "medium", "low"].reduce((a, k) => a + (dnsEmailOpen[k] || 0) + (emailCounts[k] || 0), 0);

  const openFindings = all<{ severity: string; category: string }>(`SELECT severity, category FROM findings WHERE ${orgIdClause}${demo} AND status NOT IN ('resolved','false_positive','accepted_risk','mitigated')`);
  const sevData = (["critical", "high", "medium", "low", "info"] as const).map((s) => ({ name: s, label: t(`sev.${s}`), value: openFindings.filter((f) => f.severity === s).length, color: ({ critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#60a5fa", info: "#94a3b8" } as Record<string, string>)[s] }));
  const catMap = new Map<string, number>();
  for (const f of openFindings) catMap.set(f.category, (catMap.get(f.category) || 0) + 1);
  const catData = Array.from(catMap.entries()).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ name: t(`cat.${k}`), value: v }));

  const trend = all<{ score: number; captured_at: string }>(`SELECT score, captured_at FROM score_history WHERE org_id = ? ORDER BY captured_at ASC`, orgId).slice(-14).map((r) => ({ date: r.captured_at.slice(5, 10), score: Math.round(r.score * 10) / 10 }));
  const assetDist = all<{ asset_type: string; c: number }>(`SELECT asset_type, COUNT(*) AS c FROM assets WHERE ${orgIdClause}${demo} AND removed_at IS NULL GROUP BY asset_type`).map((r) => ({ name: t(`atype.${r.asset_type}`), value: r.c }));
  const certs = all<{ hostname: string; valid_to: string | null }>(`SELECT hostname, valid_to FROM certificates WHERE ${orgIdClause} AND valid_to IS NOT NULL ORDER BY valid_to ASC LIMIT 6`);
  const months: { key: string; label: string; created: number; resolved: number }[] = [];
  for (let i = 5; i >= 0; i--) {
    const d = new Date();
    const m = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1));
    const key = m.toISOString().slice(0, 7);
    months.push({ key, label: m.toISOString().slice(2, 7), created: 0, resolved: 0 });
  }
  const allFindings = all<{ first_detected: string; resolved_at: string | null }>(`SELECT first_detected, resolved_at FROM findings WHERE ${orgIdClause}${demo}`);
  for (const f of allFindings) {
    const mk = f.first_detected.slice(0, 7);
    const c = months.find((m) => m.key === mk); if (c) c.created++;
    if (f.resolved_at) { const rk = f.resolved_at.slice(0, 7); const r = months.find((m) => m.key === rk); if (r) r.resolved++; }
  }
  const remData = months.map((m) => ({ month: m.label, created: m.created, resolved: m.resolved }));

  const priority = all<{ id: number; title: string; severity: string; asset_label: string | null; status: string; risk_score: number; category: string }>(
    `SELECT id, title, severity, asset_label, status, risk_score, category FROM findings WHERE ${orgIdClause}${demo} AND status NOT IN ('resolved','false_positive','accepted_risk') ORDER BY risk_score DESC LIMIT 7`
  );
  const events = all<{ id: number; summary: string; severity: string; created_at: string; event_type: string }>(`SELECT id, summary, severity, created_at, event_type FROM monitoring_events WHERE ${orgIdClause} ORDER BY created_at DESC LIMIT 6`);
  const { plan } = getOrgPlan(orgId);
  const scoreText = posture.score === null ? t("dash.not_assessed") : posture.score.toFixed(1);
  const ringPct = posture.score === null ? 0 : Math.max(0, Math.min(100, posture.score));

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("dash.title")}
        sub={t("dash.subtitle", { org: access.org.name })}
        icon={Gauge}
        actions={<>
          <Link href={`/app/${orgId}/assets`} className="cfw-btn cfw-btn-sm"><ShieldCheck size={14} /> {t("dash.add_domain")}</Link>
          <Link href={`/app/${orgId}/scans`} className="cfw-btn cfw-btn-primary cfw-btn-sm"><Radar size={14} /> {t("dash.start_scan")}</Link>
        </>}
      />

      {criticalOpen > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-rose-400/35 bg-rose-500/10 px-5 py-3.5">
          <div className="flex items-center gap-3 text-sm font-semibold text-rose-100"><AlertTriangle size={17} className="text-rose-300" /> {t("dash.critical_banner", { n: criticalOpen })}</div>
          <Link href={`/app/${orgId}/findings?severity=critical`} className="cfw-btn cfw-btn-sm cfw-btn-danger">{t("dash.drilldown")} <ArrowRight size={13} /></Link>
        </div>
      )}
      {posture.score === null && (
        <div className="cfw-panel flex flex-wrap items-center justify-between gap-4 p-5">
          <div>
            <div className="text-sm font-semibold text-slate-100">{t("dash.not_assessed")}</div>
            <div className="mt-1 text-xs text-slate-400">{t("dash.not_assessed_hint")}</div>
          </div>
          <Link href={`/app/${orgId}/onboarding`} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("app.nav.onboarding")} <ArrowRight size={14} /></Link>
        </div>
      )}

      {/* KPI row */}
      <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
        <div className="cfw-panel flex flex-col items-center p-6">
          <div className="text-[11px] font-bold uppercase tracking-[0.16em] text-slate-400">{t("dash.kpi.score")}</div>
          <div className="relative mt-4 flex h-44 w-44 items-center justify-center">
            <svg viewBox="0 0 120 120" className="absolute inset-0 -rotate-90" aria-hidden="true">
              <circle cx="60" cy="60" r="52" fill="none" stroke="rgba(148,163,184,0.13)" strokeWidth="9" />
              <circle cx="60" cy="60" r="52" fill="none" stroke="url(#dashGrad)" strokeWidth="9" strokeLinecap="round" strokeDasharray={`${(ringPct / 100) * 326.7} 326.7`} />
              <defs><linearGradient id="dashGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stopColor="#67e8f9" /><stop offset="100%" stopColor="#8b5cf6" /></linearGradient></defs>
            </svg>
            <div className="text-center">
              <div className="text-[2.6rem] font-bold leading-none tracking-tight text-white">{scoreText}</div>
              <div className="mt-1 text-xs text-slate-400">{t("dash.grade")} {posture.grade} · {posture.coverage.percent}% {t("dash.coverage").toLowerCase()}</div>
            </div>
          </div>
          <div className="mt-4 grid w-full grid-cols-2 gap-2 text-center text-[11px]">
            <div className="cfw-panel-soft p-2.5"><div className="text-slate-500">{t("dash.confidence")}</div><div className="mt-0.5 font-semibold text-cyan-200">{posture.confidence}</div></div>
            <div className="cfw-panel-soft p-2.5"><div className="text-slate-500">{t("dash.freshness")}</div><div className="mt-0.5 font-semibold text-slate-200">{posture.freshness ? posture.freshness.slice(0, 10) : t("common.never")}</div></div>
          </div>
          <p className="mt-4 text-[10.5px] leading-relaxed text-slate-500">{t("dash.score_note")}</p>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4">
          {[
            { label: t("dash.kpi.verified_assets"), value: verifiedAssets, sub: `/ ${totalAssets}`, tone: "text-cyan-200", href: `/app/${orgId}/assets` },
            { label: t("dash.kpi.exposed_services"), value: exposedServices, tone: "text-slate-100", href: `/app/${orgId}/assets?type=service` },
            { label: t("dash.kpi.critical"), value: criticalOpen, tone: criticalOpen > 0 ? "text-rose-300" : "text-slate-100", href: `/app/${orgId}/findings?severity=critical` },
            { label: t("dash.kpi.high"), value: highOpen, tone: highOpen > 0 ? "text-orange-300" : "text-slate-100", href: `/app/${orgId}/findings?severity=high` },
            { label: t("dash.kpi.expiring_certs"), value: expiringCerts, tone: expiringCerts > 0 ? "text-amber-200" : "text-slate-100", href: `/app/${orgId}/certificates` },
            { label: t("dash.kpi.dns_status"), value: dnsIssues === 0 ? "OK" : `${dnsIssues} ${t("dash.drilldown").toLowerCase()}`, tone: dnsIssues === 0 ? "text-emerald-300" : "text-amber-200", href: `/app/${orgId}/findings?category=email_authentication` },
            { label: t("dash.kpi.new_assets"), value: newAssets7, tone: "text-violet-200", href: `/app/${orgId}/assets` },
            { label: t("dash.kpi.resolved"), value: resolvedFindings, tone: "text-emerald-300", href: `/app/${orgId}/findings?status=resolved` },
            { label: t("dash.kpi.overdue"), value: posture.openOverdueTasks, tone: posture.openOverdueTasks > 0 ? "text-amber-200" : "text-slate-100", href: `/app/${orgId}/findings` },
            { label: t("dash.kpi.total_assets"), value: totalAssets, tone: "text-slate-100", href: `/app/${orgId}/assets` },
            { label: t("dash.kpi.email_status"), value: (emailCounts.critical || 0) + (emailCounts.high || 0) + (emailCounts.medium || 0) + (emailCounts.low || 0) === 0 ? "OK" : `${(emailCounts.critical || 0) + (emailCounts.high || 0) + (emailCounts.medium || 0) + (emailCounts.low || 0)} ${t("dash.drilldown").toLowerCase()}`, tone: "text-amber-200", href: `/app/${orgId}/findings?category=email_authentication` },
            { label: t("app.nav.plan"), value: plan.name, tone: "text-cyan-200", href: `/app/${orgId}/settings` },
          ].map((k) => (
            <Link key={k.label} href={k.href} className="cfw-panel group p-4 transition hover:-translate-y-0.5 hover:border-cyan-400/30">
              <div className="text-[11px] leading-snug text-slate-400">{k.label}</div>
              <div className={`mt-1.5 truncate text-[1.35rem] font-bold tracking-tight ${k.tone}`}>{k.value}</div>
              {"sub" in k && k.sub ? <div className="text-[10.5px] text-slate-500">{k.sub}</div> : null}
            </Link>
          ))}
        </div>
      </div>

      {/* Category scores + coverage */}
      <div className="grid gap-4 lg:grid-cols-[1.25fr_1fr]">
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-4">{t("dash.categories")}</h2>
          <div className="grid gap-3">
            {posture.breakdown.map((b) => (
              <div key={b.key} className="flex items-center gap-3">
                <div className="w-44 shrink-0 truncate text-[12.5px] text-slate-300">{b.label}</div>
                <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800/80">
                  <div className="h-full rounded-full" style={{ width: `${b.covered ? b.score : 0}%`, background: !b.covered ? "#334155" : b.score >= 80 ? "#22d3ee" : b.score >= 60 ? "#fbbf24" : "#f43f5e" }} />
                </div>
                <div className="w-24 shrink-0 text-right font-mono text-[11.5px] text-slate-400">{b.covered ? `${b.score}/100` : t("dash.no_data")}</div>
              </div>
            ))}
          </div>
          <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-white/5 pt-4">
            <span className="text-[11px] font-semibold text-slate-500">{t("dash.module_coverage")}:</span>
            {Object.entries(posture.coverage.modules).map(([m, okv]) => (
              <span key={m} className={`cfw-chip !text-[10.5px] ${okv ? "!border-emerald-400/35 !text-emerald-200" : "opacity-60"}`}>{t(`scans.module.${m}`)}: {okv ? "✓" : "—"}</span>
            ))}
          </div>
          <p className="mt-3 text-[11px] text-slate-500">{t("common.critical_visible")}</p>
        </div>
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-2">{t("dash.chart.severity")}</h2>
          <SeverityBar data={sevData} emptyLabel={t("dash.no_data")} />
        </div>
      </div>

      {/* Charts row */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-2">{t("dash.chart.trend")}</h2>
          <TrendArea data={trend} emptyLabel={t("dash.no_data")} />
        </div>
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-2">{t("dash.chart.category")}</h2>
          <CategoryDonut data={catData} emptyLabel={t("dash.no_data")} />
        </div>
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-2">{t("dash.chart.remediation")}</h2>
          <NewResolvedBar data={remData} labels={{ created: t("findings.first_detected"), resolved: t("dash.kpi.resolved") }} emptyLabel={t("dash.no_data")} />
        </div>
      </div>

      {/* Assets + certs */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-2">{t("dash.chart.assets")}</h2>
          <CategoryDonut data={assetDist} emptyLabel={t("dash.no_data")} />
        </div>
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-3">{t("dash.chart.certs")}</h2>
          {certs.length === 0 ? <div className="flex h-[220px] items-center justify-center text-xs text-slate-500">{t("dash.no_data")}</div> : (
            <div className="space-y-3">
              {certs.map((c) => {
                const days = c.valid_to ? Math.floor((Date.parse(c.valid_to) - Date.now()) / 86400000) : 0;
                return (
                  <div key={c.hostname + c.valid_to}>
                    <div className="flex items-center justify-between gap-3 text-[12px]">
                      <span className="cfw-mono truncate text-slate-200">{c.hostname}</span>
                      <span className={`cfw-badge ${days < 0 ? "sev-critical" : days <= 14 ? "sev-critical" : days <= 30 ? "sev-high" : days <= 60 ? "sev-medium" : "sev-low"}`}>{days < 0 ? t("certs.expired") : `${days} d`}</span>
                    </div>
                    <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-800/80">
                      <div className="h-full rounded-full" style={{ width: `${Math.max(3, Math.min(100, (Math.max(days, 0) / 90) * 100))}%`, background: days <= 14 ? "#f43f5e" : days <= 30 ? "#fbbf24" : "#22d3ee" }} />
                    </div>
                  </div>
                );
              })}
              <Link href={`/app/${orgId}/certificates`} className="cfw-link inline-flex items-center gap-1 text-xs">{t("app.nav.certificates")} <ArrowRight size={12} /></Link>
            </div>
          )}
        </div>
      </div>

      {/* Priority findings + events */}
      <div className="grid gap-4 xl:grid-cols-[1.5fr_1fr]">
        <div className="cfw-panel overflow-hidden">
          <div className="flex items-center justify-between border-b border-white/5 px-5 py-4">
            <h2 className="cfw-h3 flex items-center gap-2"><ShieldAlert size={16} className="text-rose-300" /> {t("dash.recent_findings")}</h2>
            <Link href={`/app/${orgId}/findings`} className="cfw-link text-xs">{t("common.view")} <ArrowRight size={12} className="inline" /></Link>
          </div>
          {priority.length === 0 ? <div className="p-6 text-xs text-slate-500">{t("findings.no_findings")}</div> : (
            <div className="cfw-table-wrap">
              <table className="cfw-table">
                <thead><tr><th>{t("common.severity")}</th><th>{t("findings.title")}</th><th>{t("common.asset")}</th><th>{t("common.risk_score")}</th><th>{t("common.status")}</th></tr></thead>
                <tbody>
                  {priority.map((f) => (
                    <tr key={f.id}>
                      <td><span className={`cfw-badge sev-${f.severity}`}>{t(`sev.${f.severity}`)}</span></td>
                      <td><Link href={`/app/${orgId}/findings/${f.id}`} className="text-slate-100 hover:text-cyan-200">{f.title}</Link><div className="mt-0.5 text-[10.5px] text-slate-500">{t(`cat.${f.category}`)}</div></td>
                      <td className="cfw-mono max-w-[200px] truncate text-[11px] text-slate-400">{f.asset_label || "—"}</td>
                      <td className="font-mono text-slate-200">{f.risk_score}</td>
                      <td><span className="cfw-chip !text-[10.5px]">{t(`fstatus.${f.status}`)}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="cfw-panel p-5">
          <div className="flex items-center justify-between">
            <h2 className="cfw-h3 flex items-center gap-2"><Activity size={16} className="text-cyan-300" /> {t("dash.recent_events")}</h2>
            <Link href={`/app/${orgId}/monitoring`} className="cfw-link text-xs">{t("common.view")}</Link>
          </div>
          <div className="mt-4 space-y-3">
            {events.length === 0 && <div className="text-xs text-slate-500">{t("mon.no_events")}</div>}
            {events.map((e) => (
              <div key={e.id} className="flex gap-3">
                <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${e.severity === "high" || e.severity === "critical" ? "bg-rose-400" : e.severity === "medium" ? "bg-amber-300" : "bg-cyan-300"}`} />
                <div className="min-w-0">
                  <div className="text-[12.5px] leading-snug text-slate-200">{e.summary}</div>
                  <div className="mt-0.5 text-[10.5px] text-slate-500">{e.created_at.slice(0, 16).replace("T", " ")} UTC · {e.event_type}</div>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-5 grid gap-2 border-t border-white/5 pt-4 text-xs">
            <Link href={`/app/${orgId}/reports`} className="cfw-btn cfw-btn-sm w-full justify-start"><FileText size={14} /> {t("reports.generate")}</Link>
            <Link href={`/app/${orgId}/notifications`} className="cfw-btn cfw-btn-sm w-full justify-start"><BellRing size={14} /> {t("notif.title")}</Link>
            <Link href={`/app/${orgId}/ai`} className="cfw-btn cfw-btn-sm w-full justify-start"><BadgeCheck size={14} /> {t("ai.title")}</Link>
          </div>
        </div>
      </div>
      <p className="text-[11px] text-slate-600">{locale.toUpperCase()} · {t("method.p4")}</p>
    </div>
  );
}
