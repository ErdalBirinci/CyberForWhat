"use client";

import React, { useMemo, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import {
  ArrowRight, BadgeCheck, BellRing, Check, ChevronDown, FileCheck2, Gauge, Globe, KeyRound, ListChecks, Lock,
  Menu, Network, Radar, ScanSearch, Server, ShieldCheck, Sparkles, X, Activity, AlertTriangle, FileText,
} from "lucide-react";
import { useLocale, LocaleSwitcher } from "./LocaleProvider";
import type { PlanLimits } from "@/lib/plans";
import ForceGraph, { type GLink, type GNode } from "./ForceGraph";

const Hero3D = dynamic(() => import("./Hero3D"), {
  ssr: false,
  loading: () => <div className="hero-visual flex items-center justify-center text-xs text-slate-500">Loading 3D attack surface…</div>,
});

type PlanView = { id: string; name: string; price_month: number; price_year: number; currency: string; limits: PlanLimits; features: string[] };

const CAP_ICONS = [Radar, Globe, Lock, Network, Server, KeyRound, FileCheck2, BellRing, Gauge, ListChecks];
const CAP_NUMS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
const HOW_NUMS = [1, 2, 3, 4, 5, 6];
const HOW_ICONS = [ShieldCheck, Radar, ScanSearch, Gauge, ListChecks, BellRing];

export default function Landing({ plans, loggedIn }: { plans: PlanView[]; loggedIn: boolean }) {
  const { t } = useLocale();
  const [menuOpen, setMenuOpen] = useState(false);
  const [billing, setBilling] = useState<"month" | "year">("month");
  const [tab, setTab] = useState<"overview" | "findings" | "certs">("overview");
  const [openFaq, setOpenFaq] = useState<number | null>(1);

  const navItems = [
    ["platform", "#platform"], ["capabilities", "#capabilities"], ["attack_surface", "#attack-surface"],
    ["monitoring", "#monitoring"], ["how_it_works", "#how-it-works"], ["pricing", "#pricing"], ["resources", "#resources"],
  ] as const;

  const graphNodes = useMemo<GNode[]>(() => [
    { id: "nordicdigital.example", label: "nordicdigital.example", type: "domain", status: "verified", detail: "Root domain (fictional). SPF ~all, DMARC p=none, no CAA, DNSSEC not enabled." },
    { id: "app.nordicdigital.example", label: "app.nordicdigital.example", type: "subdomain", status: "finding", detail: "Certificate expires in 21 days. HSTS missing. Insecure cookie attribute." },
    { id: "api.nordicdigital.example", label: "api.nordicdigital.example", type: "subdomain", status: "finding", detail: "TLS 1.1 supported. Content-Security-Policy missing." },
    { id: "mail.nordicdigital.example", label: "mail.nordicdigital.example", type: "subdomain", status: "verified", detail: "Mail infrastructure (MX)." },
    { id: "status.nordicdigital.example", label: "status.nordicdigital.example", type: "subdomain", status: "finding", detail: "Certificate expires in 10 days. No security.txt file." },
    { id: "dev-staging.nordicdigital.example", label: "dev-staging.nordicdigital.example", type: "subdomain", status: "pending", detail: "Discovered via Certificate Transparency. Pending verification and not scanned." },
    { id: "legacy-portal.nordicdigital.example", label: "legacy-portal.nordicdigital.example", type: "subdomain", status: "pending", detail: "Discovered via Certificate Transparency. Pending verification and not scanned." },
    { id: "203.0.113.20", label: "203.0.113.20", type: "ip", status: "verified", detail: "Public IP (RFC 5737 documentation range, fictional)." },
    { id: "203.0.113.10", label: "203.0.113.10", type: "ip", status: "verified", detail: "Public IP (fictional). Mail server." },
    { id: "203.0.113.30", label: "203.0.113.30", type: "ip", status: "verified", detail: "Public IP (fictional). Status page host." },
    { id: "203.0.113.20:3306", label: "203.0.113.20:3306 MySQL", type: "service", status: "exposed", detail: "MySQL database reachable from the internet." },
    { id: "203.0.113.20:3389", label: "203.0.113.20:3389 RDP", type: "service", status: "exposed", detail: "Remote Desktop reachable from the internet." },
    { id: "203.0.113.20:443", label: "203.0.113.20:443 HTTPS", type: "service", status: "verified", detail: "HTTPS endpoint." },
    { id: "tls:app", label: "TLS certificate (app)", type: "certificate", status: "finding", detail: "Expires in 21 days (fictional certificate)." },
    { id: "dns:dmarc", label: "DMARC p=none", type: "dns", status: "finding", detail: "Monitoring mode only." },
    { id: "repo:portal", label: "Public repo token (masked)", type: "repository", status: "exposed", detail: "Masked value ghp_****7X2. Never tested." },
  ], []);
  const graphLinks = useMemo<GLink[]>(() => [
    { source: "nordicdigital.example", target: "app.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "nordicdigital.example", target: "api.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "nordicdigital.example", target: "mail.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "nordicdigital.example", target: "status.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "nordicdigital.example", target: "dev-staging.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "nordicdigital.example", target: "legacy-portal.nordicdigital.example", label: "subdomain_of", inferred: true },
    { source: "app.nordicdigital.example", target: "203.0.113.20", label: "resolves_to", inferred: true },
    { source: "api.nordicdigital.example", target: "203.0.113.20", label: "resolves_to", inferred: true },
    { source: "mail.nordicdigital.example", target: "203.0.113.10", label: "resolves_to", inferred: true },
    { source: "status.nordicdigital.example", target: "203.0.113.30", label: "resolves_to", inferred: true },
    { source: "203.0.113.20:3306", target: "203.0.113.20", label: "hosted_on", inferred: true },
    { source: "203.0.113.20:3389", target: "203.0.113.20", label: "hosted_on", inferred: true },
    { source: "203.0.113.20:443", target: "203.0.113.20", label: "hosted_on", inferred: true },
    { source: "tls:app", target: "app.nordicdigital.example", label: "certificate_for", inferred: true },
    { source: "dns:dmarc", target: "nordicdigital.example", label: "dns_record", inferred: true },
    { source: "repo:portal", target: "nordicdigital.example", label: "owned_repository", inferred: true },
  ], []);

  const fmtPrice = (n: number) => (n === 0 ? "0" : n.toLocaleString("en-US"));

  return (
    <div className="relative">
      {/* ---------------- Navigation ---------------- */}
      <header className="landing-nav">
        <div className="landing-container flex h-[68px] items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5" aria-label="CyberForWhat home">
            <span className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20">
              <ShieldCheck size={19} className="text-cyan-300" />
            </span>
            <span className="text-[1.05rem] font-bold tracking-tight text-white">CyberFor<span className="text-cyan-300">What</span></span>
          </Link>
          <nav className="hidden items-center gap-1 xl:flex" aria-label="Main">
            {navItems.map(([key, href]) => (
              <a key={key} href={href} className="rounded-lg px-3 py-2 text-[13.5px] font-medium text-slate-300 transition hover:bg-white/5 hover:text-white">{t(`nav.${key}`)}</a>
            ))}
          </nav>
          <div className="flex items-center gap-2">
            <div className="hidden sm:block"><LocaleSwitcher /></div>
            <Link href={loggedIn ? "/app" : "/login"} className="cfw-btn cfw-btn-sm hidden sm:inline-flex">{t("nav.sign_in")}</Link>
            <Link href={loggedIn ? "/app" : "/register"} className="cfw-btn cfw-btn-primary cfw-btn-sm hidden md:inline-flex">{t("nav.start_free")}</Link>
            <button type="button" className="cfw-btn cfw-btn-sm xl:hidden" onClick={() => setMenuOpen((v) => !v)} aria-label={menuOpen ? t("nav.close_menu") : t("nav.open_menu")} aria-expanded={menuOpen}>
              {menuOpen ? <X size={16} /> : <Menu size={16} />}
            </button>
          </div>
        </div>
        {menuOpen && (
          <div className="border-t border-white/5 bg-slate-950/95 px-6 py-4 xl:hidden">
            <div className="grid gap-1">
              {navItems.map(([key, href]) => (
                <a key={key} href={href} onClick={() => setMenuOpen(false)} className="rounded-lg px-3 py-2.5 text-sm text-slate-200 hover:bg-white/5">{t(`nav.${key}`)}</a>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-white/5 pt-3">
              <LocaleSwitcher />
              <Link href={loggedIn ? "/app" : "/login"} className="cfw-btn cfw-btn-sm">{t("nav.sign_in")}</Link>
              <Link href={loggedIn ? "/app" : "/register"} className="cfw-btn cfw-btn-primary cfw-btn-sm">{t("nav.start_free")}</Link>
            </div>
          </div>
        )}
      </header>

      {/* ---------------- Hero ---------------- */}
      <section className="relative pb-10 pt-14 lg:pt-20">
        <div className="landing-container">
          <div className="grid items-center gap-10 lg:grid-cols-[1.02fr_1.18fr]">
            <div className="cfw-fade-up">
              <span className="cfw-eyebrow">{t("hero.badge")}</span>
              <h1 className="cfw-h1 mt-5">
                {t("hero.title_1")}
                <br />
                <span className="cfw-gradient-text">{t("hero.title_2")}</span>
              </h1>
              <p className="mt-6 max-w-xl text-[1.06rem] leading-relaxed text-slate-300/90">{t("hero.subtitle")}</p>
              <div className="mt-8 flex flex-wrap gap-3">
                <Link href={loggedIn ? "/app" : "/register"} className="cfw-btn cfw-btn-primary cfw-btn-lg">
                  {t("hero.cta_primary")} <ArrowRight size={17} />
                </Link>
                <a href="#platform" className="cfw-btn cfw-btn-lg">{t("hero.cta_secondary")}</a>
              </div>
              <ul className="mt-9 grid gap-3">
                {(["hero.pill_1", "hero.pill_2", "hero.pill_3"] as const).map((k, i) => {
                  const I = [Radar, BellRing, Gauge][i];
                  return (
                    <li key={k} className="flex items-center gap-3 text-[13.5px] text-slate-200">
                      <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10 text-cyan-300"><I size={14} /></span>
                      {t(k)}
                    </li>
                  );
                })}
              </ul>
              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-1.5 font-mono text-[11px] text-slate-500">
                <span>{t("hero.stat_1")}</span>
                <span>{t("hero.stat_2")}</span>
                <span>{t("hero.stat_3")}</span>
              </div>
            </div>
            <div className="relative">
              <Hero3D />
            </div>
          </div>
        </div>
      </section>

      {/* ---------------- Attack surface visualization ---------------- */}
      <section id="attack-surface" className="landing-section !pt-16">
        <div className="landing-container">
          <div className="mb-8 max-w-2xl">
            <span className="cfw-eyebrow">{t("viz.badge")}</span>
            <h2 className="cfw-h2 mt-4">{t("viz.title")}</h2>
            <p className="mt-4 text-[15px] leading-relaxed text-slate-300/85">{t("viz.subtitle")}</p>
          </div>
          <div className="cfw-panel p-4 md:p-6">
            <ForceGraph
              nodes={graphNodes}
              links={graphLinks}
              labels={{ search: t("assets.graph_search"), selected: t("assets.graph_selected"), inferred: "Inferred relationship", legend: t("viz.badge"), empty: t("viz.panel_empty") }}
              demoNote={t("prev.demo_note")}
            />
          </div>
        </div>
      </section>

      {/* ---------------- Platform preview ---------------- */}
      <section id="platform" className="landing-section !pt-10">
        <div className="landing-container">
          <div className="grid items-end gap-6 md:grid-cols-[1fr_auto]">
            <div className="max-w-2xl">
              <span className="cfw-eyebrow">{t("prev.badge")}</span>
              <h2 className="cfw-h2 mt-4">{t("prev.title")}</h2>
              <p className="mt-4 text-[15px] leading-relaxed text-slate-300/85">{t("prev.subtitle")}</p>
            </div>
            <div className="cfw-chip !border-amber-400/40 !text-amber-200 !bg-amber-400/10"><AlertTriangle size={13} /> {t("prev.demo_note")}</div>
          </div>

          <div className="cfw-panel mt-8 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/5 px-5 py-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200"><Activity size={16} className="text-cyan-300" /> Nordic Digital Systems Oy <span className="cfw-chip !text-[10px]">DEMO</span></div>
              <div className="flex gap-1 rounded-xl border border-white/10 bg-slate-950/50 p-1">
                {(["overview", "findings", "certs"] as const).map((k) => (
                  <button key={k} onClick={() => setTab(k)} className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${tab === k ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}>
                    {k === "overview" ? t("app.nav.dashboard") : k === "findings" ? t("app.nav.findings") : t("app.nav.certificates")}
                  </button>
                ))}
              </div>
            </div>

            {tab === "overview" && (
              <div className="grid gap-4 p-5 lg:grid-cols-[280px_1fr]">
                <div className="cfw-panel-soft flex flex-col items-center justify-center gap-2 p-6">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">{t("prev.score")}</div>
                  <div className="relative flex h-36 w-36 items-center justify-center">
                    <svg viewBox="0 0 120 120" className="absolute inset-0 -rotate-90">
                      <circle cx="60" cy="60" r="50" fill="none" stroke="rgba(148,163,184,0.14)" strokeWidth="9" />
                      <circle cx="60" cy="60" r="50" fill="none" stroke="url(#scoreGrad)" strokeWidth="9" strokeLinecap="round" strokeDasharray={`${72.6 * 3.1416} 314.16`} />
                      <defs><linearGradient id="scoreGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stopColor="#67e8f9" /><stop offset="100%" stopColor="#8b5cf6" /></linearGradient></defs>
                    </svg>
                    <div className="text-center">
                      <div className="text-4xl font-bold tracking-tight text-white">72.6</div>
                      <div className="text-[11px] text-slate-400">{t("dash.grade")} C · {t("dash.coverage")} 100%</div>
                    </div>
                  </div>
                  <div className="cfw-chip !border-rose-400/40 !text-rose-200 !bg-rose-400/10 mt-1"><AlertTriangle size={12} /> 1 {t("sev.critical").toLowerCase()}</div>
                </div>
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                  {[
                    ["prev.assets", "19", "text-cyan-200"],
                    ["prev.services", "6", "text-slate-100"],
                    ["prev.critical", "1", "text-rose-300"],
                    ["prev.cert_expiry", t("prev.cert_expiry_value"), "text-amber-200"],
                    ["prev.dns_status", t("prev.dns_status_value"), "text-amber-200"],
                    ["prev.new_assets", "2", "text-violet-200"],
                  ].map(([k, v, cls]) => (
                    <div key={k} className="cfw-panel-soft p-4">
                      <div className="text-[11px] text-slate-400">{t(k)}</div>
                      <div className={`mt-1.5 text-xl font-bold tracking-tight ${cls}`}>{v}</div>
                    </div>
                  ))}
                </div>
                <div className="cfw-panel-soft p-5 lg:col-span-2">
                  <div className="mb-2 flex items-center justify-between text-xs text-slate-400"><span>{t("prev.trend")}</span><span>{t("prev.since_30d")}</span></div>
                  <svg viewBox="0 0 600 130" className="h-32 w-full" preserveAspectRatio="none" role="img" aria-label={t("prev.trend")}>
                    <defs><linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#22d3ee" stopOpacity="0.35" /><stop offset="100%" stopColor="#22d3ee" stopOpacity="0" /></linearGradient></defs>
                    {[58, 62, 60, 66, 70, 72.6].map((v, i, arr) => {
                      const x = 20 + (i * 560) / (arr.length - 1);
                      const y = 110 - ((v - 50) / 30) * 85;
                      return <circle key={i} cx={x} cy={y} r="3.2" fill="#67e8f9" />;
                    })}
                    <polyline fill="none" stroke="#22d3ee" strokeWidth="2.4" strokeLinecap="round" points={[58, 62, 60, 66, 70, 72.6].map((v, i, arr) => `${20 + (i * 560) / (arr.length - 1)},${110 - ((v - 50) / 30) * 85}`).join(" ")} />
                    <polygon fill="url(#trendFill)" points={`20,120 ${[58, 62, 60, 66, 70, 72.6].map((v, i, arr) => `${20 + (i * 560) / (arr.length - 1)},${110 - ((v - 50) / 30) * 85}`).join(" ")} 580,120`} />
                    {["-40d", "-34d", "-21d", "-14d", "-2d", t("common.date")].map((lbl, i, arr) => <text key={i} x={20 + (i * 560) / (arr.length - 1)} y={127} fontSize="9" fill="#64748b" textAnchor="middle">{lbl}</text>)}
                  </svg>
                </div>
              </div>
            )}
            {tab === "findings" && (
              <div className="cfw-table-wrap p-2">
                <table className="cfw-table">
                  <thead><tr><th>{t("common.severity")}</th><th>{t("findings.title")}</th><th>{t("common.asset")}</th><th>{t("common.status")}</th><th>{t("common.risk_score")}</th></tr></thead>
                  <tbody>
                    {[
                      ["critical", "Potential GitHub token exposed in public repository", "portal/src/config.ts", "in_progress", "100"],
                      ["high", "MySQL database reachable from the internet (TCP 3306)", "203.0.113.20:3306", "open", "89"],
                      ["high", "TLS certificate expires in 10 day(s)", "status.nordicdigital.example", "open", "80"],
                      ["high", "Remote Desktop Protocol reachable from the internet (TCP 3389)", "203.0.113.20:3389", "acknowledged", "84"],
                      ["medium", "Strict-Transport-Security (HSTS) header missing", "app.nordicdigital.example", "open", "55"],
                      ["low", "DMARC is in monitoring mode only (p=none)", "nordicdigital.example", "open", "27"],
                    ].map(([sev, title, asset, status, risk]) => (
                      <tr key={title}>
                        <td><span className={`cfw-badge sev-${sev}`}>{t(`sev.${sev}`)}</span></td>
                        <td className="text-slate-200">{title}</td>
                        <td className="cfw-mono text-[11.5px] text-slate-400">{asset}</td>
                        <td><span className="cfw-chip !text-[10.5px]">{t(`fstatus.${status}`)}</span></td>
                        <td className="font-mono text-slate-200">{risk}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {tab === "certs" && (
              <div className="space-y-4 p-5">
                {[
                  ["app.nordicdigital.example", 21, 90 + 21, "medium"],
                  ["status.nordicdigital.example", 10, 90 + 10, "high"],
                  ["api.nordicdigital.example", 240, 330, "low"],
                ].map(([host, days, total, sev]) => {
                  const d = Number(days); const tot = Number(total);
                  const pct = Math.max(3, Math.min(100, (d / tot) * 100));
                  return (
                    <div key={String(host)} className="cfw-panel-soft p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="cfw-mono text-[12.5px] text-slate-100">{host}</span>
                        <span className={`cfw-badge sev-${sev}`}>{d} {t("certs.days_left").toLowerCase()}</span>
                      </div>
                      <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800/80">
                        <div className="h-full rounded-full" style={{ width: `${pct}%`, background: d <= 14 ? "#f43f5e" : d <= 30 ? "#fbbf24" : "#22d3ee" }} />
                      </div>
                    </div>
                  );
                })}
                <p className="text-xs text-slate-500">{t("prev.demo_note")}</p>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* ---------------- Capabilities ---------------- */}
      <section id="capabilities" className="landing-section">
        <div className="landing-container">
          <div className="mb-10 max-w-2xl">
            <span className="cfw-eyebrow">{t("nav.capabilities")}</span>
            <h2 className="cfw-h2 mt-4">{t("cap.title")}</h2>
            <p className="mt-4 text-[15px] text-slate-300/85">{t("cap.subtitle")}</p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            {CAP_NUMS.map((n, i) => {
              const I = CAP_ICONS[i];
              return (
                <article key={n} className="cfw-panel group p-5 transition duration-200 hover:-translate-y-0.5 hover:border-cyan-400/35">
                  <div className="flex items-center justify-between">
                    <span className="cfw-feature-icon"><I size={19} /></span>
                    <span className="cfw-step-num">0{n}</span>
                  </div>
                  <h3 className="cfw-h3 mt-4">{t(`cap.${n}.title`)}</h3>
                  <p className="mt-2 text-[12.5px] leading-relaxed text-slate-400">{t(`cap.${n}.desc`)}</p>
                </article>
              );
            })}
          </div>
        </div>
      </section>

      {/* ---------------- How it works ---------------- */}
      <section id="how-it-works" className="landing-section !pt-10">
        <div className="landing-container">
          <div className="mb-10 max-w-2xl">
            <span className="cfw-eyebrow">{t("nav.how_it_works")}</span>
            <h2 className="cfw-h2 mt-4">{t("how.title")}</h2>
            <p className="mt-4 text-[15px] text-slate-300/85">{t("how.subtitle")}</p>
          </div>
          <ol className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {HOW_NUMS.map((n, i) => {
              const I = HOW_ICONS[i];
              return (
                <li key={n} className="cfw-panel relative p-6">
                  <div className="flex items-center gap-3">
                    <span className="cfw-feature-icon !h-9 !w-9"><I size={17} /></span>
                    <span className="cfw-step-num">STEP 0{n}</span>
                  </div>
                  <h3 className="cfw-h3 mt-4">{t(`how.${n}.title`)}</h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-slate-400">{t(`how.${n}.desc`)}</p>
                  {n !== 6 && <span className="absolute right-5 top-5 text-cyan-400/30"><ArrowRight size={16} /></span>}
                </li>
              );
            })}
          </ol>
        </div>
      </section>

      {/* ---------------- Monitoring highlight ---------------- */}
      <section id="monitoring" className="landing-section !pt-6">
        <div className="landing-container">
          <div className="cfw-panel grid gap-8 overflow-hidden p-7 md:grid-cols-2 md:p-10">
            <div>
              <span className="cfw-eyebrow">{t("mon.title")}</span>
              <h2 className="cfw-h2 mt-4">{t("cap.8.desc").split(".")[0]}.</h2>
              <p className="mt-4 text-[14.5px] leading-relaxed text-slate-300/85">{t("mon.subtitle")}</p>
              <div className="mt-6 flex flex-wrap gap-2">
                {["daily", "weekly", "monthly", "custom"].map((f) => <span key={f} className="cfw-chip">{t(`mon.${f}`)}</span>)}
              </div>
            </div>
            <div className="space-y-3">
              {[
                ["mon.event.service_new", "high", "203.0.113.20 · TCP 3306"],
                ["mon.event.certificate_changed", "low", "app.nordicdigital.example"],
                ["mon.event.dns_changed", "medium", "SPF / DMARC configuration"],
                ["mon.event.asset_new", "medium", "dev-staging.nordicdigital.example"],
                ["mon.event.header_regression", "high", "Strict-Transport-Security removed"],
              ].map(([k, sev, asset]) => (
                <div key={k} className="cfw-panel-soft flex items-center justify-between gap-3 p-3.5">
                  <div>
                    <div className="text-[13px] font-semibold text-slate-200">{t(k)}</div>
                    <div className="cfw-mono mt-0.5 text-[11px] text-slate-500">{asset}</div>
                  </div>
                  <span className={`cfw-badge sev-${sev}`}>{t(`sev.${sev}`)}</span>
                </div>
              ))}
              <p className="text-[11px] text-slate-500">{t("prev.demo_note")}</p>
            </div>
          </div>
        </div>
      </section>

      {/* ---------------- Pricing ---------------- */}
      <section id="pricing" className="landing-section">
        <div className="landing-container">
          <div className="mb-8 flex flex-col items-start justify-between gap-6 md:flex-row md:items-end">
            <div className="max-w-2xl">
              <span className="cfw-eyebrow">{t("nav.pricing")}</span>
              <h2 className="cfw-h2 mt-4">{t("pricing.title")}</h2>
              <p className="mt-4 text-[15px] text-slate-300/85">{t("pricing.subtitle")}</p>
            </div>
            <div className="flex rounded-xl border border-white/10 bg-slate-950/60 p-1">
              {(["month", "year"] as const).map((b) => (
                <button key={b} onClick={() => setBilling(b)} className={`rounded-lg px-4 py-2 text-xs font-semibold ${billing === b ? "bg-cyan-400/15 text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}>
                  {b === "month" ? t("pricing.monthly") : t("pricing.yearly")}
                </button>
              ))}
            </div>
          </div>
          <div className="grid gap-5 lg:grid-cols-3">
            {plans.map((p) => {
              const popular = p.id === "professional";
              const price = billing === "month" ? p.price_month : p.price_year;
              return (
                <article key={p.id} className={`cfw-panel relative flex flex-col p-7 ${popular ? "border-cyan-400/45 cfw-glow-ring" : ""}`}>
                  {popular && <span className="absolute -top-3 left-7 rounded-full border border-cyan-300/50 bg-cyan-400 px-3 py-0.5 text-[10.5px] font-bold uppercase tracking-wider text-slate-950">{t("pricing.popular")}</span>}
                  <h3 className="text-lg font-bold text-white">{p.name}</h3>
                  <div className="mt-4 flex items-end gap-1.5">
                    <span className="text-4xl font-bold tracking-tight text-white">{fmtPrice(price)}<span className="ml-1 text-lg font-semibold text-slate-300">{p.currency === "EUR" ? "€" : p.currency}</span></span>
                    <span className="pb-1 text-xs text-slate-400">{billing === "month" ? t("pricing.per_month") : t("pricing.per_year")}</span>
                  </div>
                  <div className="mt-5 grid gap-1.5 text-[12.5px] text-slate-300">
                    <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxDomains} {t("pricing.domains")}</span>
                    <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxAssets.toLocaleString("en-US")} {t("pricing.assets")}</span>
                    <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxMembers} {t("pricing.members")}</span>
                    <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxScansPerMonth.toLocaleString("en-US")} {t("pricing.scans_month")}</span>
                    {p.limits.maxVerifiedIps > 0 && <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxVerifiedIps} {t("pricing.ips")}</span>}
                    {p.limits.maxRepos > 0 && <span className="flex items-center gap-2"><Check size={13} className="text-cyan-300" /> {p.limits.maxRepos} {t("pricing.repos")}</span>}
                  </div>
                  <div className="cfw-divider my-5" />
                  <ul className="grid flex-1 gap-2.5 text-[13px] text-slate-300">
                    {p.features.map((f) => (
                      <li key={f} className="flex items-start gap-2.5"><Check size={14} className="mt-0.5 shrink-0 text-cyan-300" /> {t(`plan.feat.${f}`)}</li>
                    ))}
                  </ul>
                  <Link href={loggedIn ? "/app" : "/register"} className={`cfw-btn mt-7 w-full ${popular ? "cfw-btn-primary" : ""}`}>{loggedIn ? t("pricing.login_to_choose") : t("pricing.cta")}</Link>
                </article>
              );
            })}
          </div>
          <p className="mt-5 text-center text-xs text-slate-500">{t("pricing.billing_note")}</p>
        </div>
      </section>

      {/* ---------------- Methodology / policy / assessments ---------------- */}
      <section className="landing-section !pt-6">
        <div className="landing-container grid gap-5 lg:grid-cols-2">
          <div className="cfw-panel p-7">
            <span className="cfw-eyebrow">{t("method.title")}</span>
            <h2 className="cfw-h2 mt-3 !text-[1.6rem]">{t("method.title")}</h2>
            <p className="mt-3 text-sm text-slate-400">{t("method.subtitle")}</p>
            <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="cfw-panel-soft flex items-center gap-2.5 p-3 text-[12.5px] text-slate-200"><BadgeCheck size={15} className="shrink-0 text-cyan-300" /> {t(`method.point_${i}`)}</div>
              ))}
            </div>
            <div className="mt-5 space-y-3 text-[13px] leading-relaxed text-slate-300/85">
              <p>{t("method.p1")}</p><p>{t("method.p2")}</p><p>{t("method.p3")}</p><p>{t("method.p4")}</p>
            </div>
          </div>
          <div className="grid gap-5">
            <div className="cfw-panel p-7">
              <span className="cfw-eyebrow">{t("scanpolicy.title")}</span>
              <h2 className="cfw-h2 mt-3 !text-[1.6rem]">{t("scanpolicy.title")}</h2>
              <p className="mt-3 text-sm text-slate-400">{t("scanpolicy.subtitle")}</p>
              <ul className="mt-4 grid gap-2.5 text-[13px] text-slate-300">
                {[1, 2, 3, 4, 5, 6].map((i) => <li key={i} className="flex items-start gap-2.5"><ShieldCheck size={14} className="mt-0.5 shrink-0 text-cyan-300" /> {t(`scanpolicy.${i}`)}</li>)}
              </ul>
            </div>
            <div className="cfw-panel p-7">
              <span className="cfw-eyebrow">{t("assess.title")}</span>
              <h2 className="cfw-h2 mt-3 !text-[1.6rem]">{t("assess.title")}</h2>
              <ul className="mt-4 grid gap-x-5 gap-y-2 text-[13px] text-slate-300 sm:grid-cols-2">
                {Array.from({ length: 13 }, (_, i) => i + 1).map((i) => <li key={i} className="flex items-start gap-2"><span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" /> {t(`assess.${i}`)}</li>)}
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* ---------------- FAQ ---------------- */}
      <section className="landing-section !pt-6">
        <div className="landing-container">
          <div className="mb-8 max-w-2xl"><span className="cfw-eyebrow">FAQ</span><h2 className="cfw-h2 mt-4">{t("faq.title")}</h2></div>
          <div className="grid gap-3 lg:grid-cols-2">
            {[1, 2, 3, 4, 5, 6, 7, 8].map((i) => (
              <div key={i} className="cfw-panel-soft overflow-hidden">
                <button type="button" className="flex w-full items-center justify-between gap-4 p-4 text-left text-[14px] font-semibold text-slate-100" onClick={() => setOpenFaq(openFaq === i ? null : i)} aria-expanded={openFaq === i}>
                  {t(`faq.q${i}`)}
                  <ChevronDown size={16} className={`shrink-0 text-cyan-300 transition ${openFaq === i ? "rotate-180" : ""}`} />
                </button>
                {openFaq === i && <p className="px-4 pb-4 text-[13px] leading-relaxed text-slate-400">{t(`faq.a${i}`)}</p>}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ---------------- Resources + CTA ---------------- */}
      <section id="resources" className="landing-section !pt-4">
        <div className="landing-container">
          <div className="cfw-panel flex flex-col items-start justify-between gap-6 bg-gradient-to-br from-cyan-500/10 via-transparent to-violet-500/10 p-8 md:flex-row md:items-center md:p-10">
            <div>
              <span className="cfw-eyebrow">{t("res.title")}</span>
              <h2 className="cfw-h2 mt-3 !text-[1.7rem]">{t("footer.copy")}</h2>
              <div className="mt-5 flex flex-wrap gap-2">
                {[["res.documentation", "/docs", FileText], ["res.privacy", "/privacy", Lock], ["res.terms", "/terms", ShieldCheck], ["res.contact", "/contact", Globe]].map(([k, href, I]) => {
                  const Icon = I as typeof FileText;
                  return <Link key={k as string} href={href as string} className="cfw-btn cfw-btn-sm"><Icon size={14} /> {t(k as string)}</Link>;
                })}
              </div>
            </div>
            <Link href={loggedIn ? "/app" : "/register"} className="cfw-btn cfw-btn-primary cfw-btn-lg">{t("nav.start_free")} <ArrowRight size={17} /></Link>
          </div>
        </div>
      </section>

      <footer className="border-t border-white/5 py-10">
        <div className="landing-container grid gap-8 md:grid-cols-[1.4fr_1fr_1fr_1fr]">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/40 bg-cyan-400/10"><ShieldCheck size={16} className="text-cyan-300" /></span>
              <span className="font-bold text-white">CyberFor<span className="text-cyan-300">What</span></span>
            </div>
            <p className="mt-3 max-w-xs text-xs leading-relaxed text-slate-500">{t("footer.copy")}</p>
            <div className="mt-4"><LocaleSwitcher compact /></div>
          </div>
          <div>
            <div className="text-xs font-bold uppercase tracking-[0.14em] text-slate-400">{t("footer.product")}</div>
            <div className="mt-3 grid gap-2 text-[13px] text-slate-400">
              <a href="#platform" className="hover:text-cyan-200">{t("nav.platform")}</a>
              <a href="#capabilities" className="hover:text-cyan-200">{t("nav.capabilities")}</a>
              <a href="#pricing" className="hover:text-cyan-200">{t("nav.pricing")}</a>
              <a href="#attack-surface" className="hover:text-cyan-200">{t("nav.attack_surface")}</a>
            </div>
          </div>
          <div>
            <div className="text-xs font-bold uppercase tracking-[0.14em] text-slate-400">{t("footer.resources")}</div>
            <div className="mt-3 grid gap-2 text-[13px] text-slate-400">
              <Link href="/docs" className="hover:text-cyan-200">{t("res.documentation")}</Link>
              <a href="#how-it-works" className="hover:text-cyan-200">{t("nav.how_it_works")}</a>
              <Link href="/contact" className="hover:text-cyan-200">{t("res.contact")}</Link>
            </div>
          </div>
          <div>
            <div className="text-xs font-bold uppercase tracking-[0.14em] text-slate-400">{t("footer.legal")}</div>
            <div className="mt-3 grid gap-2 text-[13px] text-slate-400">
              <Link href="/privacy" className="hover:text-cyan-200">{t("res.privacy")}</Link>
              <Link href="/terms" className="hover:text-cyan-200">{t("res.terms")}</Link>
            </div>
          </div>
        </div>
        <div className="landing-container mt-8 flex flex-wrap items-center justify-between gap-3 border-t border-white/5 pt-5 text-[11px] text-slate-600">
          <span>© {new Date().getFullYear()} CyberForWhat. Fictional demo data is always labeled.</span>
          <span className="inline-flex items-center gap-1.5"><Sparkles size={12} /> {t("method.point_4")}</span>
        </div>
      </footer>
    </div>
  );
}
