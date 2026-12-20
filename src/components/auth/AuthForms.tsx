"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowRight, BadgeCheck, BellRing, Gauge, ShieldCheck } from "lucide-react";
import { useLocale, LocaleSwitcher } from "../LocaleProvider";

function AuthShell({ title, sub, children }: { title: string; sub: string; children: React.ReactNode }) {
  const { t } = useLocale();
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between px-6 py-5">
        <Link href="/" className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20"><ShieldCheck size={19} className="text-cyan-300" /></span>
          <span className="text-[1.05rem] font-bold tracking-tight text-white">CyberFor<span className="text-cyan-300">What</span></span>
        </Link>
        <LocaleSwitcher />
      </header>
      <main className="mx-auto grid w-full max-w-5xl flex-1 items-center gap-10 px-6 py-8 lg:grid-cols-[1fr_1.05fr]">
        <div className="hidden lg:block">
          <span className="cfw-eyebrow">{t("hero.badge")}</span>
          <h1 className="cfw-h2 mt-4">{t("brand.tagline")}</h1>
          <p className="mt-4 max-w-md text-[15px] leading-relaxed text-slate-300/85">{t("hero.subtitle")}</p>
          <ul className="mt-8 grid gap-3 text-sm text-slate-300">
            {[["hero.pill_1", BadgeCheck], ["hero.pill_2", BellRing], ["hero.pill_3", Gauge]].map(([k, I]) => {
              const Icon = I as typeof BadgeCheck;
              return (
                <li key={k as string} className="flex items-center gap-3">
                  <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10 text-cyan-300"><Icon size={15} /></span>
                  {t(k as string)}
                </li>
              );
            })}
          </ul>
          <p className="mt-8 max-w-sm text-xs leading-relaxed text-slate-500">{t("onb.auth_note")}</p>
        </div>
        <div className="cfw-panel w-full p-7 sm:p-8">
          <h2 className="text-2xl font-bold tracking-tight text-white">{title}</h2>
          <p className="mt-1.5 text-sm text-slate-400">{sub}</p>
          <div className="mt-6">{children}</div>
        </div>
      </main>
    </div>
  );
}

function Msg({ msg }: { msg: { kind: "error" | "ok" | "info"; text: string; link?: { href: string; label: string } } | null }) {
  if (!msg) return null;
  const cls = msg.kind === "error" ? "border-rose-400/40 bg-rose-400/10 text-rose-200" : msg.kind === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : "border-cyan-400/30 bg-cyan-400/10 text-cyan-100";
  return (
    <div className={`mb-4 rounded-xl border px-3.5 py-3 text-[13px] leading-relaxed ${cls}`} role={msg.kind === "error" ? "alert" : "status"}>
      {msg.text}
      {msg.link && <div className="mt-2"><Link href={msg.link.href} className="cfw-link font-semibold underline">{msg.link.label} →</Link></div>}
    </div>
  );
}

export function LoginForm() {
  const { t } = useLocale();
  const router = useRouter();
  const params = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "error" | "ok"; text: string } | null>(null);
  const next = params.get("next") || "/app";

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try {
      const res = await fetch("/api/auth/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, password, code: code || undefined }) });
      const j = await res.json();
      if (!res.ok) { setMsg({ kind: "error", text: j.error || t("error.generic") }); return; }
      if (j.mfaRequired) { setMfaRequired(true); setMsg({ kind: "ok", text: t("auth.mfa_title") }); return; }
      router.push(next.startsWith("/") ? next : "/app");
      router.refresh();
    } catch { setMsg({ kind: "error", text: t("error.network") }); } finally { setBusy(false); }
  };

  return (
    <AuthShell title={t("auth.login_title")} sub={t("auth.login_sub")}>
      <Msg msg={msg} />
      <form onSubmit={submit} className="grid gap-4">
        <div><label className="cfw-label" htmlFor="email">{t("common.email")}</label><input id="email" type="email" required autoComplete="email" className="cfw-input" value={email} onChange={(e) => setEmail(e.target.value)} /></div>
        <div>
          <div className="flex items-center justify-between"><label className="cfw-label" htmlFor="password">{t("common.password")}</label><Link href="/forgot-password" className="mb-1.5 text-xs text-cyan-300 hover:underline">{t("auth.forgot")}</Link></div>
          <input id="password" type="password" required autoComplete="current-password" className="cfw-input" value={password} onChange={(e) => setPassword(e.target.value)} />
        </div>
        {mfaRequired && (
          <div><label className="cfw-label" htmlFor="code">{t("auth.mfa_code")}</label><input id="code" inputMode="numeric" autoComplete="one-time-code" className="cfw-input" value={code} onChange={(e) => setCode(e.target.value)} /></div>
        )}
        <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary mt-1 w-full">{busy ? t("common.loading") : t("auth.login_cta")} <ArrowRight size={16} /></button>
      </form>
      <p className="mt-5 text-center text-[13px] text-slate-400">{t("auth.no_account")} <Link href="/register" className="cfw-link font-semibold">{t("nav.start_free")}</Link></p>
    </AuthShell>
  );
}

export function RegisterForm() {
  const { t } = useLocale();
  const router = useRouter();
  const [form, setForm] = useState({ name: "", orgName: "", email: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "error" | "ok" | "info"; text: string; link?: { href: string; label: string } } | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try {
      const res = await fetch("/api/auth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(form) });
      const j = await res.json();
      if (!res.ok) { setMsg({ kind: "error", text: j.error || t("error.generic") }); return; }
      if (j.verifyUrl) {
        // Email delivery is not configured on this server: show the verification link directly.
        setMsg({ kind: "info", text: t("auth.verify_pending"), link: { href: j.verifyUrl, label: t("auth.verify_title") } });
        setTimeout(() => { router.push(`/app/${j.orgId}/onboarding`); router.refresh(); }, 1200);
      } else {
        router.push(`/app/${j.orgId}/onboarding`);
        router.refresh();
      }
    } catch { setMsg({ kind: "error", text: t("error.network") }); } finally { setBusy(false); }
  };

  return (
    <AuthShell title={t("auth.register_title")} sub={t("auth.register_sub")}>
      <Msg msg={msg} />
      <form onSubmit={submit} className="grid gap-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div><label className="cfw-label" htmlFor="name">{t("auth.name")}</label><input id="name" required minLength={2} className="cfw-input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
          <div><label className="cfw-label" htmlFor="orgName">{t("auth.company")}</label><input id="orgName" required minLength={2} className="cfw-input" value={form.orgName} onChange={(e) => setForm({ ...form, orgName: e.target.value })} /></div>
        </div>
        <div><label className="cfw-label" htmlFor="email">{t("common.email")}</label><input id="email" type="email" required autoComplete="email" className="cfw-input" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
        <div><label className="cfw-label" htmlFor="password">{t("common.password")}</label><input id="password" type="password" required minLength={10} autoComplete="new-password" className="cfw-input" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /><p className="mt-1.5 text-[11px] text-slate-500">≥ 10 chars · upper, lower, number</p></div>
        <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary mt-1 w-full">{busy ? t("common.loading") : t("auth.register_cta")} <ArrowRight size={16} /></button>
      </form>
      <p className="mt-5 text-center text-[13px] text-slate-400">{t("auth.have_account")} <Link href="/login" className="cfw-link font-semibold">{t("auth.login_cta")}</Link></p>
    </AuthShell>
  );
}

export function ForgotForm() {
  const { t } = useLocale();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "error" | "ok" | "info"; text: string; link?: { href: string; label: string } } | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    try {
      const res = await fetch("/api/auth/forgot", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }) });
      const j = await res.json();
      if (!res.ok) { setMsg({ kind: "error", text: j.error || t("error.generic") }); return; }
      setMsg({ kind: "info", text: j.message, link: j.resetUrl ? { href: j.resetUrl, label: t("auth.reset_title") } : undefined });
    } catch { setMsg({ kind: "error", text: t("error.network") }); } finally { setBusy(false); }
  };
  return (
    <AuthShell title={t("auth.forgot_title")} sub={t("auth.forgot_sub")}>
      <Msg msg={msg} />
      <form onSubmit={submit} className="grid gap-4">
        <div><label className="cfw-label" htmlFor="email">{t("common.email")}</label><input id="email" type="email" required className="cfw-input" value={email} onChange={(e) => setEmail(e.target.value)} /></div>
        <button type="submit" disabled={busy} className="cfw-btn cfw-btn-primary w-full">{busy ? t("common.loading") : t("auth.send_reset")}</button>
      </form>
      <p className="mt-5 text-center text-[13px] text-slate-400"><Link href="/login" className="cfw-link">{t("auth.login_cta")}</Link></p>
    </AuthShell>
  );
}

export function ResetForm() {
  const { t } = useLocale();
  const params = useSearchParams();
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "error" | "ok"; text: string } | null>(null);
  const token = params.get("token") || "";
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setMsg(null);
    try {
      const res = await fetch("/api/auth/forgot", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action: "reset", token, password }) });
      const j = await res.json();
      if (!res.ok) { setMsg({ kind: "error", text: j.error || t("error.generic") }); return; }
      setMsg({ kind: "ok", text: t("common.saved") });
      setTimeout(() => router.push("/login"), 800);
    } catch { setMsg({ kind: "error", text: t("error.network") }); } finally { setBusy(false); }
  };
  return (
    <AuthShell title={t("auth.reset_title")} sub={t("auth.new_password")}>
      <Msg msg={msg} />
      {!token && <p className="mb-4 rounded-xl border border-amber-400/40 bg-amber-400/10 px-3.5 py-3 text-[13px] text-amber-200">Reset token is missing from the link.</p>}
      <form onSubmit={submit} className="grid gap-4">
        <div><label className="cfw-label" htmlFor="password">{t("auth.new_password")}</label><input id="password" type="password" required minLength={10} autoComplete="new-password" className="cfw-input" value={password} onChange={(e) => setPassword(e.target.value)} /></div>
        <button type="submit" disabled={busy || !token} className="cfw-btn cfw-btn-primary w-full">{busy ? t("common.loading") : t("auth.reset_cta")}</button>
      </form>
    </AuthShell>
  );
}

export function VerifyEmailForm() {
  const { t } = useLocale();
  const params = useSearchParams();
  const token = params.get("token") || "";
  const [state, setState] = useState<"idle" | "busy" | "ok" | "error">("idle");
  const [text, setText] = useState("");
  useEffect(() => {
    if (!token) { setState("error"); setText("Verification token is missing."); return; }
    setState("busy");
    fetch("/api/auth/verify-email", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token }) })
      .then(async (r) => { const j = await r.json(); if (r.ok) { setState("ok"); setText(t("auth.verify_done")); } else { setState("error"); setText(j.error || t("error.generic")); } })
      .catch(() => { setState("error"); setText(t("error.network")); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);
  return (
    <AuthShell title={t("auth.verify_title")} sub={state === "ok" ? t("auth.verify_done") : t("common.loading")}>
      <div className={`rounded-xl border px-4 py-3 text-sm ${state === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-200" : state === "error" ? "border-rose-400/40 bg-rose-400/10 text-rose-200" : "border-cyan-400/30 bg-cyan-400/10 text-cyan-100"}`}>
        {state === "busy" ? t("common.loading") : text}
      </div>
      <div className="mt-5 flex gap-3">
        <Link href={state === "ok" ? "/app" : "/login"} className="cfw-btn cfw-btn-primary flex-1">{state === "ok" ? t("nav.dashboard") : t("auth.login_cta")}</Link>
        <Link href="/" className="cfw-btn">{t("app.nav.home")}</Link>
      </div>
    </AuthShell>
  );
}

export function AuthFallback() {
  return <div className="flex min-h-screen items-center justify-center text-sm text-slate-400">Loading…</div>;
}
