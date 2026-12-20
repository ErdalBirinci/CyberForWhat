import React from "react";

export function PageHeader({ title, sub, actions, icon: Icon }: { title: string; sub?: string; actions?: React.ReactNode; icon?: React.ComponentType<{ size?: number }> }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <div className="flex items-center gap-2.5">
          {Icon && <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/25 bg-cyan-400/10 text-cyan-300"><Icon size={18} /></span>}
          <h1 className="text-[1.65rem] font-bold tracking-tight text-white sm:text-[1.9rem]">{title}</h1>
        </div>
        {sub && <p className="mt-1.5 max-w-3xl text-[13.5px] text-slate-400">{sub}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

