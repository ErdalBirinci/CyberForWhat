"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity, Bell, Bot, Building2, FileText, FolderGit2, LayoutDashboard, ListChecks, LogOut, Menu, Network, Radar,
  Settings, Shield, ShieldAlert, ShieldCheck, Sparkles, X, Lock,
} from "lucide-react";
import { useLocale, LocaleSwitcher } from "./LocaleProvider";

export type ShellOrg = { id: number; name: string; is_demo: number; plan_id?: string | null; role?: string };

export default function AppShell({
  org, orgs, user, unread, role, viaMsp, isPlatformAdmin, children,
}: {
  org: ShellOrg;
  orgs: ShellOrg[];
  user: { id: number; name: string; email: string; email_verified: boolean; mfa_enabled: boolean };
  unread: number;
  role: string;
  viaMsp: boolean;
  isPlatformAdmin: boolean;
  children: React.ReactNode;
}) {
  const { t } = useLocale();
  const pathname = usePathname();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const base = `/app/${org.id}`;

  const items: { href: string; key: string; icon: React.ComponentType<{ size?: number }>; badge?: number; exact?: boolean }[] = [
    { href: base, key: "dashboard", icon: LayoutDashboard, exact: true },
    { href: `${base}/assets`, key: "assets", icon: Network },
    { href: `${base}/scans`, key: "scans", icon: Radar },
    { href: `${base}/findings`, key: "findings", icon: ShieldAlert },
    { href: `${base}/certificates`, key: "certificates", icon: Lock },
    { href: `${base}/monitoring`, key: "monitoring", icon: Activity },
    { href: `${base}/reports`, key: "reports", icon: FileText },
    { href: `${base}/repos`, key: "repos", icon: FolderGit2 },
    { href: `${base}/ai`, key: "ai", icon: Bot },
    { href: `${base}/notifications`, key: "notifications", icon: Bell, badge: unread },
    { href: `${base}/msp`, key: "msp", icon: Building2 },
    { href: `${base}/settings`, key: "settings", icon: Settings },
    { href: `${base}/onboarding`, key: "onboarding", icon: ListChecks },
  ];

  const logout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    router.push("/");
    router.refresh();
  };

  const Nav = (
    <nav className="flex flex-col gap-1" aria-label="Application">
      {items.map((it) => {
        const active = it.exact ? pathname === it.href : pathname === it.href || pathname.startsWith(it.href + "/");
        const I = it.icon;
        return (
          <Link key={it.href} href={it.href} onClick={() => setOpen(false)} className={`cfw-navlink ${active ? "active" : ""}`}>
            <I size={16} />
            <span className="flex-1">{t(`app.nav.${it.key}`)}</span>
            {it.badge ? <span className="rounded-full bg-cyan-400/20 px-1.5 py-0.5 text-[10px] font-bold text-cyan-200">{it.badge}</span> : null}
          </Link>
        );
      })}
      {isPlatformAdmin && (
        <Link href="/admin" onClick={() => setOpen(false)} className={`cfw-navlink ${pathname.startsWith("/admin") ? "active" : ""}`}>
          <Shield size={16} /><span className="flex-1">{t("app.nav.admin")}</span>
        </Link>
      )}
    </nav>
  );

  return (
    <div className="min-h-screen">
      {/* Top bar */}
      <header className="sticky top-0 z-40 border-b border-white/5 bg-[rgba(4,8,15,0.82)] backdrop-blur-xl">
        <div className="flex h-16 items-center gap-3 px-4 md:px-6">
          <button type="button" className="cfw-btn cfw-btn-sm lg:hidden" onClick={() => setOpen(true)} aria-label={t("nav.open_menu")}><Menu size={16} /></button>
          <Link href="/" className="flex shrink-0 items-center gap-2">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20"><ShieldCheck size={16} className="text-cyan-300" /></span>
            <span className="hidden text-[0.98rem] font-bold tracking-tight text-white sm:block">CyberFor<span className="text-cyan-300">What</span></span>
          </Link>
          <div className="cfw-divider mx-1 hidden h-6 w-px !bg-white/10 lg:block" />
          <div className="relative hidden min-w-0 md:block">
            <select
              aria-label={t("app.nav.switch_org")}
              className="cfw-select !w-auto max-w-[240px] !py-1.5 !text-[13px]"
              value={org.id}
              onChange={(e) => router.push(`/app/${e.target.value}`)}
            >
              {!orgs.some((o) => o.id === org.id) && <option value={org.id}>{org.name}</option>}
              {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}{o.is_demo ? " (DEMO)" : ""}</option>)}
            </select>
          </div>
          <div className="min-w-0 flex-1 md:hidden">
            <div className="truncate text-[13px] font-semibold text-slate-200">{org.name}</div>
            <div className="text-[10px] text-slate-500">{t(`app.nav.plan`)}: {org.plan_id || "starter"}</div>
          </div>
          <div className="ml-auto flex items-center gap-2">
            {org.is_demo ? <span className="cfw-badge sev-medium hidden sm:inline-flex">DEMO</span> : null}
            <span className="cfw-chip hidden !text-[11px] lg:inline-flex">{t("app.nav.plan")}: {org.plan_id || "starter"}</span>
            <LocaleSwitcher />
            <div className="hidden items-center gap-2 rounded-xl border border-white/10 bg-slate-950/40 py-1 pl-2 pr-1 lg:flex">
              <div className="text-right leading-tight">
                <div className="max-w-[140px] truncate text-[12px] font-semibold text-slate-200">{user.name}</div>
                <div className="text-[10px] text-slate-500">{t(`role.${role}`)}</div>
              </div>
              <button type="button" onClick={logout} className="cfw-btn cfw-btn-sm !px-2" title={t("nav.sign_out")} aria-label={t("nav.sign_out")}><LogOut size={14} /></button>
            </div>
          </div>
        </div>
        {org.is_demo ? (
          <div className="border-t border-amber-400/20 bg-amber-400/10 px-4 py-1.5 text-center text-[11.5px] text-amber-100 md:px-6">
            {t("common.demo_banner")}
          </div>
        ) : null}
        {viaMsp ? (
          <div className="border-t border-violet-400/20 bg-violet-500/10 px-4 py-1.5 text-center text-[11.5px] text-violet-100 md:px-6">
            MSP access: {t("msp.approve_note")}
          </div>
        ) : null}
      </header>

      <div className="flex">
        {/* Desktop sidebar */}
        <aside className="sticky top-16 hidden h-[calc(100vh-4rem)] w-[248px] shrink-0 overflow-y-auto border-r border-white/5 px-3 py-5 lg:block">
          <div className="mb-4 px-2">
            <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">{t("common.organization")}</div>
            <div className="mt-1 truncate text-[14px] font-semibold text-slate-100">{org.name}</div>
          </div>
          {Nav}
          <div className="mt-6 rounded-xl border border-white/5 bg-white/[0.02] p-3 text-[11px] leading-relaxed text-slate-500">
            <div className="flex items-center gap-2 text-cyan-300/90"><Sparkles size={13} /> {t("brand.tagline")}</div>
            <p className="mt-1.5">{t("method.point_4")}</p>
          </div>
        </aside>

        {/* Mobile drawer */}
        {open && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
            <div className="absolute left-0 top-0 h-full w-[280px] overflow-y-auto border-r border-white/10 bg-[#07101f] p-4">
              <div className="mb-4 flex items-center justify-between">
                <span className="font-bold text-white">CyberFor<span className="text-cyan-300">What</span></span>
                <button type="button" className="cfw-btn cfw-btn-sm !px-2" onClick={() => setOpen(false)} aria-label={t("nav.close_menu")}><X size={16} /></button>
              </div>
              <div className="mb-4">
                <select aria-label={t("app.nav.switch_org")} className="cfw-select !py-2 !text-[13px]" value={org.id} onChange={(e) => { setOpen(false); router.push(`/app/${e.target.value}`); }}>
                  {!orgs.some((o) => o.id === org.id) && <option value={org.id}>{org.name}</option>}
                  {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}{o.is_demo ? " (DEMO)" : ""}</option>)}
                </select>
              </div>
              {Nav}
              <button type="button" onClick={logout} className="cfw-btn cfw-btn-sm mt-6 w-full"><LogOut size={14} /> {t("nav.sign_out")}</button>
            </div>
          </div>
        )}

        <main className="min-w-0 flex-1 px-4 py-6 md:px-8 md:py-8">{children}</main>
      </div>
    </div>
  );
}

