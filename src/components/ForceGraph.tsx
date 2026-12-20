"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, type SimulationNodeDatum, type SimulationLinkDatum } from "d3-force";

export type GNode = { id: string; label: string; type: string; status?: string; detail?: string };
export type GLink = { source: string; target: string; label: string; inferred?: boolean };

type SimNode = GNode & SimulationNodeDatum;
type SimLink = SimulationLinkDatum<SimNode> & { label: string; inferred?: boolean };

const STATUS_COLORS: Record<string, string> = {
  verified: "#22d3ee", pending: "#8b5cf6", exposed: "#f43f5e", finding: "#fbbf24", historical: "#64748b", out_of_scope: "#64748b", rejected: "#64748b", info: "#94a3b8",
};

export default function ForceGraph({
  nodes,
  links,
  height = 540,
  labels,
  showSearch = true,
  demoNote,
}: {
  nodes: GNode[];
  links: GLink[];
  height?: number;
  labels: { search: string; selected: string; inferred: string; legend: string; empty: string };
  showSearch?: boolean;
  demoNote?: string;
}) {
  const [simNodes, setSimNodes] = useState<SimNode[]>([]);
  const [simLinks, setSimLinks] = useState<SimLink[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [, setTick] = useState(0);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragRef = useRef<{ node: SimNode | null; panning: boolean; sx: number; sy: number; vx: number; vy: number }>({ node: null, panning: false, sx: 0, sy: 0, vx: 0, vy: 0 });

  const W = 920;
  const H = height;

  useEffect(() => {
    const n: SimNode[] = nodes.map((d) => ({ ...d }));
    const l: SimLink[] = links.map((d) => ({ ...d }));
    if (!n.length) {
      setSimNodes([]);
      setSimLinks([]);
      return;
    }
    const sim = forceSimulation<SimNode>(n)
      .force("link", forceLink<SimNode, SimLink>(l).id((d) => d.id).distance((lk) => (lk.inferred ? 95 : 70)).strength(0.5))
      .force("charge", forceManyBody().strength(-230))
      .force("center", forceCenter(W / 2, H / 2))
      .force("collide", forceCollide<SimNode>().radius(26))
      .alphaDecay(0.035)
      .on("tick", () => {
        for (const d of n) {
          d.x = Math.max(40, Math.min(W - 40, d.x ?? W / 2));
          d.y = Math.max(34, Math.min(H - 34, d.y ?? H / 2));
        }
        setTick((t) => t + 1);
      });
    sim.alpha(0.9).restart();
    setSimNodes(n);
    setSimLinks(l);
    return () => { sim.stop(); };
  }, [nodes, links, H]);

  useEffect(() => {
    setSelectedId(null);
  }, [nodes]);

  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      setView((v) => {
        const k = Math.max(0.45, Math.min(2.6, v.k * (e.deltaY < 0 ? 1.12 : 0.89)));
        return { ...v, k };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  const selected = simNodes.find((n) => n.id === selectedId) || null;
  const neighbors = useMemo(() => {
    if (!selectedId) return new Set<string>();
    const s = new Set<string>();
    for (const l of links) {
      const src = typeof l.source === "string" ? l.source : l.source;
      const tgt = l.target;
      if (src === selectedId) s.add(tgt);
      if (tgt === selectedId) s.add(src);
    }
    return s;
  }, [selectedId, links]);

  const q = query.trim().toLowerCase();
  const matches = (n: SimNode) => !q || n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q);

  const toSvgPoint = (clientX: number, clientY: number) => {
    const el = svgRef.current;
    if (!el) return { x: 0, y: 0 };
    const rect = el.getBoundingClientRect();
    const x = ((clientX - rect.left) / rect.width) * W;
    const y = ((clientY - rect.top) / rect.height) * H;
    return { x: (x - view.x) / view.k, y: (y - view.y) / view.k };
  };

  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (dragRef.current.node) {
      const p = toSvgPoint(e.clientX, e.clientY);
      dragRef.current.node.fx = p.x;
      dragRef.current.node.fy = p.y;
      dragRef.current.node.x = p.x;
      dragRef.current.node.y = p.y;
      setTick((t) => t + 1);
    } else if (dragRef.current.panning) {
      const rect = svgRef.current!.getBoundingClientRect();
      const dx = ((e.clientX - dragRef.current.sx) / rect.width) * W;
      const dy = ((e.clientY - dragRef.current.sy) / rect.height) * H;
      setView((v) => ({ ...v, x: dragRef.current.vx + dx, y: dragRef.current.vy + dy }));
    }
  };

  const endDrag = () => {
    if (dragRef.current.node) {
      dragRef.current.node.fx = null;
      dragRef.current.node.fy = null;
    }
    dragRef.current = { node: null, panning: false, sx: 0, sy: 0, vx: 0, vy: 0 };
  };

  const nodeRadius = (n: GNode) => (n.type === "domain" ? 15 : n.type === "subdomain" ? 10 : n.type === "ip" ? 11 : n.type === "service" ? 8.5 : 9);

  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_280px]">
      <div className="relative overflow-hidden rounded-2xl border border-white/10 bg-[radial-gradient(circle_at_50%_40%,rgba(14,50,80,0.5)_0%,rgba(4,10,20,0.9)_75%)]" style={{ height }}>
        {showSearch && (
          <div className="absolute left-3 top-3 z-10 w-56">
            <input className="cfw-input !py-1.5 !text-xs !bg-slate-950/80" placeholder={labels.search} value={query} onChange={(e) => setQuery(e.target.value)} aria-label={labels.search} />
          </div>
        )}
        {nodes.length === 0 ? (
          <div className="flex h-full items-center justify-center p-6 text-sm text-slate-500">{labels.empty}</div>
        ) : (
          <svg
            ref={svgRef}
            viewBox={`0 0 ${W} ${H}`}
            className="h-full w-full touch-none select-none"
            onPointerDown={(e) => {
              if (e.target === e.currentTarget || (e.target as Element).tagName === "svg") {
                dragRef.current = { node: null, panning: true, sx: e.clientX, sy: e.clientY, vx: view.x, vy: view.y };
                (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
              }
            }}
            onPointerMove={onPointerMove}
            onPointerUp={endDrag}
            onPointerLeave={endDrag}
          >
            <defs>
              <pattern id="fg-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(120,150,200,0.07)" strokeWidth="1" />
              </pattern>
            </defs>
            <rect width={W} height={H} fill="url(#fg-grid)" />
            <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
              {simLinks.map((l, i) => {
                const s = l.source as SimNode;
                const t = l.target as SimNode;
                if (!s || !t || typeof s !== "object" || typeof t !== "object") return null;
                const dim = (selectedId && s.id !== selectedId && t.id !== selectedId) || (q && !matches(s) && !matches(t));
                return (
                  <line
                    key={i}
                    x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                    stroke={l.inferred ? "rgba(148,163,184,0.4)" : "rgba(34,211,238,0.42)"}
                    strokeWidth={selectedId && (s.id === selectedId || t.id === selectedId) ? 1.8 : 1.1}
                    strokeDasharray={l.inferred ? "4 4" : undefined}
                    opacity={dim ? 0.18 : 0.9}
                  />
                );
              })}
              {simNodes.map((n) => {
                const color = STATUS_COLORS[n.status || "info"] || "#94a3b8";
                const isSel = n.id === selectedId;
                const isNeighbor = neighbors.has(n.id);
                const isMatch = matches(n);
                const dim = (selectedId && !isSel && !isNeighbor) || !isMatch;
                return (
                  <g
                    key={n.id}
                    transform={`translate(${n.x ?? 0},${n.y ?? 0})`}
                    opacity={dim ? 0.22 : 1}
                    style={{ cursor: "pointer" }}
                    onPointerDown={(e) => {
                      e.stopPropagation();
                      dragRef.current = { node: n, panning: false, sx: e.clientX, sy: e.clientY, vx: 0, vy: 0 };
                      (e.currentTarget.ownerSVGElement as Element)?.setPointerCapture?.(e.pointerId);
                    }}
                    onClick={(e) => { e.stopPropagation(); setSelectedId((cur) => (cur === n.id ? null : n.id)); }}
                  >
                    {isSel && <circle r={nodeRadius(n) + 7} fill="none" stroke="#e0f9ff" strokeWidth="1.4" />}
                    {n.type === "domain" && <circle r={nodeRadius(n)} fill={`${color}26`} stroke={color} strokeWidth="2" />}
                    {n.type === "subdomain" && <circle r={nodeRadius(n)} fill={`${color}26`} stroke={color} strokeWidth="2" />}
                    {n.type === "ip" && <rect x={-nodeRadius(n)} y={-nodeRadius(n)} width={nodeRadius(n) * 2} height={nodeRadius(n) * 2} rx="3" fill={`${color}26`} stroke={color} strokeWidth="2" />}
                    {n.type === "service" && <polygon points={`0,${-nodeRadius(n) - 2} ${nodeRadius(n)},${nodeRadius(n)} ${-nodeRadius(n)},${nodeRadius(n)}`} fill={`${color}2e`} stroke={color} strokeWidth="2" />}
                    {!["domain", "subdomain", "ip", "service"].includes(n.type) && <circle r={nodeRadius(n)} fill={`${color}26`} stroke={color} strokeWidth="1.8" />}
                    {(n.type === "domain" || isSel) && (
                      <text y={nodeRadius(n) + 14} textAnchor="middle" fontSize="10.5" fill="#dbe7f5" style={{ paintOrder: "stroke", stroke: "#04080f", strokeWidth: 3 }} className="mono">
                        {n.label}
                      </text>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>
        )}
        {demoNote && <div className="pointer-events-none absolute bottom-2 right-3 text-[10px] text-slate-500">{demoNote}</div>}
      </div>

      <aside className="cfw-panel-soft flex flex-col gap-3 p-4 text-sm">
        <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-300/80">{labels.selected}</div>
        {selected ? (
          <div className="space-y-2">
            <div className="cfw-mono break-all text-[12.5px] text-slate-100">{selected.label}</div>
            <div className="flex flex-wrap gap-1.5">
              <span className="cfw-chip !text-[10px]">{selected.type}</span>
              {selected.status && <span className="cfw-chip !text-[10px]" style={{ color: STATUS_COLORS[selected.status] || "#cbd5e1", borderColor: `${STATUS_COLORS[selected.status] || "#94a3b8"}55` }}>{selected.status.replace(/_/g, " ")}</span>}
            </div>
            {selected.detail && <p className="text-xs leading-relaxed text-slate-300">{selected.detail}</p>}
            <div className="space-y-1 border-t border-white/5 pt-2">
              {links.filter((l) => l.source === selected.id || l.target === selected.id).slice(0, 8).map((l, i) => (
                <div key={i} className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                  <span className="truncate">{l.source === selected.id ? "→" : "←"} {l.source === selected.id ? l.target : l.source}</span>
                  <span className="cfw-chip !px-1.5 !py-0 !text-[9.5px]">{l.label}{l.inferred ? " · ~" : ""}</span>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-500">{labels.empty}</p>
        )}
        <div className="mt-auto space-y-1.5 border-t border-white/5 pt-3 text-[10.5px] text-slate-400">
          <div className="font-semibold uppercase tracking-[0.14em] text-slate-500">{labels.legend}</div>
          {[["verified", "Verified"], ["pending", "Pending verification"], ["finding", "Finding"], ["exposed", "Unprotected exposure"]].map(([k, lbl]) => (
            <div key={k} className="flex items-center gap-2"><span className="inline-block h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[k] }} />{lbl}</div>
          ))}
          <div className="flex items-center gap-2"><span className="inline-block h-px w-4 border-t border-dashed border-slate-400" />{labels.inferred}</div>
        </div>
      </aside>
    </div>
  );
}
