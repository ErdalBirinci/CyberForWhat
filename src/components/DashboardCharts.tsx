"use client";

import React from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const PIE_COLORS = ["#22d3ee", "#8b5cf6", "#38bdf8", "#a78bfa", "#2dd4bf", "#f472b6", "#fbbf24", "#94a3b8", "#fb923c"];

const tooltipStyle = { background: "#0b1526", border: "1px solid rgba(103,140,196,0.3)", borderRadius: 10, fontSize: 12, color: "#e6edf7" };

export function SeverityBar({ data, emptyLabel }: { data: { name: string; label: string; value: number; color: string }[]; emptyLabel: string }) {
  if (!data.some((d) => d.value > 0)) return <div className="flex h-[220px] items-center justify-center text-xs text-slate-500">{emptyLabel}</div>;
  return (
    <div style={{ width: "100%", height: 220 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(120,150,200,0.1)" vertical={false} />
          <XAxis dataKey="label" tick={{ fill: "#8fa3bf", fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis allowDecimals={false} tick={{ fill: "#61768f", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(103,140,196,0.08)" }} />
          <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={46}>
            {data.map((d) => <Cell key={d.name} fill={d.color} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function CategoryDonut({ data, emptyLabel }: { data: { name: string; value: number }[]; emptyLabel: string }) {
  if (!data.length) return <div className="flex h-[220px] items-center justify-center text-xs text-slate-500">{emptyLabel}</div>;
  return (
    <div style={{ width: "100%", height: 220 }}>
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="name" innerRadius={52} outerRadius={82} paddingAngle={2} stroke="none">
            {data.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} />
        </PieChart>
      </ResponsiveContainer>
      <div className="-mt-3 flex flex-wrap justify-center gap-x-3 gap-y-1 text-[10.5px] text-slate-400">
        {data.slice(0, 6).map((d, i) => (
          <span key={d.name} className="inline-flex items-center gap-1.5"><span className="inline-block h-2 w-2 rounded-sm" style={{ background: PIE_COLORS[i % PIE_COLORS.length] }} />{d.name} ({d.value})</span>
        ))}
      </div>
    </div>
  );
}

export function TrendArea({ data, emptyLabel }: { data: { date: string; score: number }[]; emptyLabel: string }) {
  if (data.length === 0) return <div className="flex h-[220px] items-center justify-center text-xs text-slate-500">{emptyLabel}</div>;
  return (
    <div style={{ width: "100%", height: 220 }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, left: -22, bottom: 0 }}>
          <defs>
            <linearGradient id="scoreArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.38} />
              <stop offset="100%" stopColor="#22d3ee" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(120,150,200,0.1)" vertical={false} />
          <XAxis dataKey="date" tick={{ fill: "#8fa3bf", fontSize: 10.5 }} axisLine={false} tickLine={false} />
          <YAxis domain={[0, 100]} tick={{ fill: "#61768f", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={tooltipStyle} />
          <Area type="monotone" dataKey="score" stroke="#22d3ee" strokeWidth={2.4} fill="url(#scoreArea)" dot={{ r: 3, fill: "#67e8f9", strokeWidth: 0 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function NewResolvedBar({ data, labels, emptyLabel }: { data: { month: string; created: number; resolved: number }[]; labels: { created: string; resolved: string }; emptyLabel: string }) {
  if (!data.some((d) => d.created || d.resolved)) return <div className="flex h-[220px] items-center justify-center text-xs text-slate-500">{emptyLabel}</div>;
  return (
    <div style={{ width: "100%", height: 220 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(120,150,200,0.1)" vertical={false} />
          <XAxis dataKey="month" tick={{ fill: "#8fa3bf", fontSize: 10.5 }} axisLine={false} tickLine={false} />
          <YAxis allowDecimals={false} tick={{ fill: "#61768f", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(103,140,196,0.08)" }} />
          <Bar dataKey="created" name={labels.created} fill="#fb923c" radius={[5, 5, 0, 0]} maxBarSize={26} />
          <Bar dataKey="resolved" name={labels.resolved} fill="#34d399" radius={[5, 5, 0, 0]} maxBarSize={26} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
