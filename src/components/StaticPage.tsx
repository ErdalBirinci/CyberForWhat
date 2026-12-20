import Link from "next/link";
import { ShieldCheck } from "lucide-react";

export default function StaticPage({ title, sections, back }: { title: string; sections: { h: string; p: string }[]; back: string }) {
  return (
    <div className="min-h-screen">
      <div className="mx-auto max-w-3xl px-6 py-12">
        <div className="flex items-center justify-between">
          <Link href="/" className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-400/25 to-violet-500/20"><ShieldCheck size={19} className="text-cyan-300" /></span>
            <span className="text-[1.05rem] font-bold tracking-tight text-white">CyberFor<span className="text-cyan-300">What</span></span>
          </Link>
          <Link href="/" className="cfw-btn cfw-btn-sm">← {back}</Link>
        </div>
        <h1 className="cfw-h2 mt-12">{title}</h1>
        <div className="mt-8 space-y-5">
          {sections.map((s) => (
            <section key={s.h} className="cfw-panel p-6">
              <h2 className="cfw-h3">{s.h}</h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-300/90">{s.p}</p>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
