"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Canvas, useFrame, type ThreeEvent } from "@react-three/fiber";
import { OrbitControls } from "@react-three/drei";
import * as THREE from "three";
import type { OrbitControls as OrbitControlsImpl } from "three-stdlib";
import { useLocale } from "./LocaleProvider";

export type DemoNode = {
  id: string;
  label: string;
  kind: "core" | "domain" | "subdomain" | "ip" | "service" | "cert" | "dns" | "repo";
  state: "verified" | "pending" | "exposed" | "finding" | "info";
  detail: string;
  position: [number, number, number];
};

// Fictional demo topology: Nordic Digital Systems Oy (demo organization).
export const DEMO_NODES: DemoNode[] = [
  { id: "core", label: "Core enterprise infrastructure", kind: "core", state: "verified", detail: "Fictional enterprise network core for Nordic Digital Systems Oy.", position: [0, 0, 0] },
  { id: "nordicdigital.example", label: "nordicdigital.example", kind: "domain", state: "verified", detail: "Root domain. SPF ~all, DMARC p=none, no CAA, DNSSEC not enabled.", position: [0.95, 0.18, 0.1] },
  { id: "app.nordicdigital.example", label: "app.nordicdigital.example", kind: "subdomain", state: "finding", detail: "Customer portal. Certificate expires in 21 days; HSTS missing; insecure cookie attribute.", position: [2.35, 1.25, -0.35] },
  { id: "api.nordicdigital.example", label: "api.nordicdigital.example", kind: "subdomain", state: "finding", detail: "Public API. TLS 1.1 supported; Content-Security-Policy missing.", position: [2.45, 0.1, 0.95] },
  { id: "mail.nordicdigital.example", label: "mail.nordicdigital.example", kind: "subdomain", state: "verified", detail: "Mail infrastructure (MX). SMTP, submission and IMAPS ports.", position: [1.65, -1.2, -0.75] },
  { id: "status.nordicdigital.example", label: "status.nordicdigital.example", kind: "subdomain", state: "finding", detail: "Status page. Certificate expires in 10 days; no security.txt file.", position: [2.05, -0.85, 1.3] },
  { id: "dev-staging.nordicdigital.example", label: "dev-staging.nordicdigital.example", kind: "subdomain", state: "pending", detail: "Discovered through Certificate Transparency. Pending verification — not scanned.", position: [-1.55, 1.55, -0.35] },
  { id: "legacy-portal.nordicdigital.example", label: "legacy-portal.nordicdigital.example", kind: "subdomain", state: "pending", detail: "Discovered through Certificate Transparency. Pending verification — not scanned.", position: [-1.95, -1.05, 0.6] },
  { id: "203.0.113.20", label: "203.0.113.20", kind: "ip", state: "verified", detail: "Public IP (RFC 5737 documentation range, fictional). Hosts app and api endpoints.", position: [3.25, 0.35, -1.1] },
  { id: "203.0.113.10", label: "203.0.113.10", kind: "ip", state: "verified", detail: "Public IP (fictional). Mail server.", position: [2.35, -1.75, -0.2] },
  { id: "203.0.113.30", label: "203.0.113.30", kind: "ip", state: "verified", detail: "Public IP (fictional). Status page host.", position: [2.6, -1.25, 1.75] },
  { id: "203.0.113.20:3306", label: "203.0.113.20:3306 — MySQL", kind: "service", state: "exposed", detail: "MySQL database reachable from the internet. High-severity exposure.", position: [3.75, 1.15, -1.55] },
  { id: "203.0.113.20:3389", label: "203.0.113.20:3389 — RDP", kind: "service", state: "exposed", detail: "Remote Desktop reachable from the internet. High-severity exposure.", position: [4.05, 0.35, -1.75] },
  { id: "203.0.113.20:443", label: "203.0.113.20:443 — HTTPS", kind: "service", state: "verified", detail: "HTTPS endpoint. TLS 1.2 / TLS 1.3 supported.", position: [3.55, -0.25, -1.85] },
  { id: "cert-app", label: "Certificate — app.nordicdigital.example", kind: "cert", state: "finding", detail: "Fictional certificate. Expires in 21 days.", position: [2.85, 1.95, -0.15] },
  { id: "cert-api", label: "Certificate — api.nordicdigital.example", kind: "cert", state: "verified", detail: "Fictional certificate. Valid for 240 days. Issued by Demo Let's Encrypt Authority.", position: [3.05, 0.75, 1.25] },
  { id: "dns:dmarc", label: "DMARC — p=none", kind: "dns", state: "finding", detail: "DMARC is in monitoring mode only (p=none). SPF uses ~all (softfail).", position: [-1.05, -1.65, 1.1] },
  { id: "repo:portal", label: "Public repository token (masked)", kind: "repo", state: "exposed", detail: "Fictional demo: a GitHub token pattern was detected in a public repository. Value masked: ghp_****7X2.", position: [-2.5, -0.15, -1.15] },
];

export const DEMO_LINKS: [string, string][] = [
  ["core", "nordicdigital.example"],
  ["nordicdigital.example", "app.nordicdigital.example"],
  ["nordicdigital.example", "api.nordicdigital.example"],
  ["nordicdigital.example", "mail.nordicdigital.example"],
  ["nordicdigital.example", "status.nordicdigital.example"],
  ["nordicdigital.example", "dev-staging.nordicdigital.example"],
  ["nordicdigital.example", "legacy-portal.nordicdigital.example"],
  ["app.nordicdigital.example", "203.0.113.20"],
  ["api.nordicdigital.example", "203.0.113.20"],
  ["mail.nordicdigital.example", "203.0.113.10"],
  ["status.nordicdigital.example", "203.0.113.30"],
  ["203.0.113.20", "203.0.113.20:3306"],
  ["203.0.113.20", "203.0.113.20:3389"],
  ["203.0.113.20", "203.0.113.20:443"],
  ["app.nordicdigital.example", "cert-app"],
  ["api.nordicdigital.example", "cert-api"],
  ["nordicdigital.example", "dns:dmarc"],
  ["nordicdigital.example", "repo:portal"],
];

const STATE_COLOR: Record<DemoNode["state"], string> = {
  verified: "#22d3ee",
  pending: "#8b5cf6",
  exposed: "#f43f5e",
  finding: "#fbbf24",
  info: "#94a3b8",
};

const SIGNAL_PATHS: [string, string][] = [
  ["core", "nordicdigital.example"],
  ["nordicdigital.example", "app.nordicdigital.example"],
  ["nordicdigital.example", "api.nordicdigital.example"],
  ["app.nordicdigital.example", "203.0.113.20"],
  ["203.0.113.20", "203.0.113.20:3306"],
  ["nordicdigital.example", "status.nordicdigital.example"],
  ["core", "repo:portal"],
];

function curveBetween(a: THREE.Vector3, b: THREE.Vector3): THREE.QuadraticBezierCurve3 {
  const mid = a.clone().add(b).multiplyScalar(0.5);
  mid.y += 0.25 + a.distanceTo(b) * 0.05;
  mid.z += 0.15;
  return new THREE.QuadraticBezierCurve3(a, mid, b);
}

function nodeGeometry(kind: DemoNode["kind"]): THREE.BufferGeometry {
  switch (kind) {
    case "core": return new THREE.IcosahedronGeometry(0.44, 1);
    case "domain": return new THREE.OctahedronGeometry(0.2, 0);
    case "subdomain": return new THREE.SphereGeometry(0.125, 20, 20);
    case "ip": return new THREE.BoxGeometry(0.2, 0.2, 0.2);
    case "service": return new THREE.ConeGeometry(0.13, 0.28, 5);
    case "cert": return new THREE.TorusGeometry(0.11, 0.035, 10, 24);
    default: return new THREE.DodecahedronGeometry(0.14, 0);
  }
}

function Scene({ selectedId, onSelect, onHover, autoRotate, reduced }: { selectedId: string | null; onSelect: (id: string) => void; onHover: (n: { id: string; label: string } | null) => void; autoRotate: boolean; reduced: boolean }) {
  const group = useRef<THREE.Group>(null);
  const controls = useRef<OrbitControlsImpl>(null);
  const startRef = useRef<number | null>(null);
  const nodesById = useMemo(() => new Map(DEMO_NODES.map((n) => [n.id, n])), []);
  const geometryCache = useMemo(() => {
    const cache = new Map<DemoNode["kind"], THREE.BufferGeometry>();
    for (const n of DEMO_NODES) if (!cache.has(n.kind)) cache.set(n.kind, nodeGeometry(n.kind));
    return cache;
  }, []);
  const links = useMemo(() => DEMO_LINKS.map(([a, b]) => ({ a, b, curve: curveBetween(new THREE.Vector3(...nodesById.get(a)!.position), new THREE.Vector3(...nodesById.get(b)!.position)), tube: (() => { const c = curveBetween(new THREE.Vector3(...nodesById.get(a)!.position), new THREE.Vector3(...nodesById.get(b)!.position)); return new THREE.TubeGeometry(c, 20, 0.0065, 5, false); })() })), [nodesById]);
  const signals = useMemo(() => SIGNAL_PATHS.map(([a, b], i) => ({ curve: curveBetween(new THREE.Vector3(...nodesById.get(a)!.position), new THREE.Vector3(...nodesById.get(b)!.position)), offset: i / SIGNAL_PATHS.length, color: STATE_COLOR[nodesById.get(b)!.state] })), [nodesById]);
  const signalRefs = useRef<(THREE.Mesh | null)[]>([]);
  const pulseRef = useRef<THREE.Mesh>(null);
  const [floatTick, setFloatTick] = useState(0);

  useEffect(() => {
    controls.current?.reset();
  }, []);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (group.current) {
      // Slow elegant rotation of the whole surface; eases in when autoRotate is on.
      if (autoRotate) group.current.rotation.y += Math.min(delta, 0.05) * 0.085;
      group.current.position.y = Math.sin(t * 0.35) * 0.045;
    }
    signals.forEach((s, i) => {
      const m = signalRefs.current[i];
      if (!m) return;
      const p = (t * 0.11 + s.offset) % 1;
      const pos = s.curve.getPointAt(p);
      m.position.set(pos.x, pos.y, pos.z);
      const sc = Math.sin(p * Math.PI) * 0.9 + 0.25;
      m.scale.setScalar(sc);
    });
    if (pulseRef.current) {
      const s = 1 + Math.sin(t * 1.6) * 0.06;
      pulseRef.current.scale.setScalar(s);
    }
    // gentle node bobbing
    const next = Math.floor(t * 2);
    if (next !== startRef.current) {
      startRef.current = next;
      setFloatTick(next);
    }
  });

  return (
    <>
      <ambientLight intensity={0.55} />
      <pointLight position={[4, 5, 5]} intensity={38} color="#67e8f9" distance={20} />
      <pointLight position={[-5, -3, 3]} intensity={22} color="#8b5cf6" distance={20} />
      <pointLight position={[0, 0, 2.2]} intensity={9} color="#22d3ee" distance={7} />
      <group ref={group}>
        {/* Connection paths */}
        {links.map((l, i) => {
          const target = nodesById.get(l.b)!;
          const hot = target.state === "exposed" || target.state === "finding";
          return (
            <mesh key={i} geometry={l.tube}>
              <meshBasicMaterial color={hot ? STATE_COLOR[target.state] : "#3b82f6"} transparent opacity={hot ? 0.4 : 0.22} />
            </mesh>
          );
        })}
        {/* Animated signal particles along connection paths */}
        {!reduced && signals.map((s, i) => (
          <mesh key={`sig-${i}`} ref={(el) => { signalRefs.current[i] = el; }}>
            <sphereGeometry args={[0.045, 10, 10]} />
            <meshBasicMaterial color={s.color} transparent opacity={0.95} />
          </mesh>
        ))}
        {/* Core */}
        <mesh geometry={geometryCache.get("core")} position={[0, 0, 0]}>
          <meshStandardMaterial color="#0e4b63" emissive="#22d3ee" emissiveIntensity={0.55} wireframe />
        </mesh>
        <mesh ref={pulseRef}>
          <icosahedronGeometry args={[0.24, 1]} />
          <meshStandardMaterial color="#082332" emissive="#22d3ee" emissiveIntensity={1.25} roughness={0.25} metalness={0.6} />
        </mesh>
        <mesh rotation={[Math.PI / 2.2, 0.2, 0]}>
          <torusGeometry args={[0.78, 0.008, 8, 80]} />
          <meshBasicMaterial color="#22d3ee" transparent opacity={0.5} />
        </mesh>
        <mesh rotation={[Math.PI / 3, 0.6, 0.4]}>
          <torusGeometry args={[1.05, 0.006, 8, 90]} />
          <meshBasicMaterial color="#8b5cf6" transparent opacity={0.38} />
        </mesh>
        <pointLight color="#22d3ee" intensity={4} distance={3} />
        {/* Nodes */}
        {DEMO_NODES.filter((n) => n.kind !== "core").map((n) => {
          const selected = selectedId === n.id;
          const color = STATE_COLOR[n.state];
          const bob = reduced ? 0 : Math.sin((floatTick + n.position[0] * 2 + n.position[2] * 3) * 0.9) * 0.02;
          return (
            <group key={n.id} position={[n.position[0], n.position[1] + bob, n.position[2]]}>
              <mesh
                geometry={geometryCache.get(n.kind)}
                scale={selected ? 1.55 : 1}
                onClick={(e: ThreeEvent<MouseEvent>) => { e.stopPropagation(); onSelect(n.id); }}
                onPointerOver={(e: ThreeEvent<PointerEvent>) => { e.stopPropagation(); onHover({ id: n.id, label: n.label }); document.body.style.cursor = "pointer"; }}
                onPointerOut={() => { onHover(null); document.body.style.cursor = ""; }}
              >
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={n.state === "pending" ? 0.25 : 0.75} roughness={0.32} metalness={0.45} transparent opacity={n.state === "pending" ? 0.7 : 1} />
              </mesh>
              {selected && (
                <mesh rotation={[Math.PI / 2, 0, 0]}>
                  <ringGeometry args={[0.24, 0.27, 40]} />
                  <meshBasicMaterial color="#e0f9ff" side={THREE.DoubleSide} />
                </mesh>
              )}
              {n.state === "exposed" && (
                <pointLight color="#f43f5e" intensity={selected ? 3.2 : 1.8} distance={1.3} />
              )}
            </group>
          );
        })}
      </group>
      <OrbitControls ref={controls} makeDefault enablePan={false} enableZoom minDistance={5.2} maxDistance={11.5} minPolarAngle={Math.PI / 3.1} maxPolarAngle={Math.PI / 1.72} rotateSpeed={0.55} />
    </>
  );
}

function StaticFallback() {
  const { t } = useLocale();
  return (
    <div className="absolute inset-0 flex flex-col items-center justify-center gap-4 p-6">
      <div className="relative h-56 w-56">
        <div className="absolute inset-0 rounded-full border border-cyan-400/30" />
        <div className="absolute inset-6 rounded-full border border-cyan-400/20" />
        <div className="absolute inset-0 m-auto h-16 w-16 rotate-45 rounded-lg border border-cyan-300/60 bg-cyan-400/10" />
        {[0, 60, 120, 180, 240, 300].map((deg) => (
          <span key={deg} className="absolute left-1/2 top-1/2 h-2.5 w-2.5 rounded-full bg-cyan-300" style={{ transform: `rotate(${deg}deg) translateX(112px)` }} />
        ))}
        <span className="absolute left-[86%] top-[18%] h-3 w-3 rounded-full bg-rose-400" />
        <span className="absolute left-[12%] top-[70%] h-3 w-3 rounded-full bg-amber-300" />
      </div>
      <p className="max-w-sm text-center text-xs text-slate-400">{t("viz.hint")} — 3D rendering is not available in this browser; a static preview is shown.</p>
    </div>
  );
}

export default function Hero3D() {
  const { t } = useLocale();
  const [webgl, setWebgl] = useState<boolean | null>(null);
  const [reduced, setReduced] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hover, setHover] = useState<{ id: string; label: string } | null>(null);
  const [autoRotate, setAutoRotate] = useState(true);

  useEffect(() => {
    try {
      const c = document.createElement("canvas");
      const gl = c.getContext("webgl2") || c.getContext("webgl");
      setWebgl(!!gl);
    } catch {
      setWebgl(false);
    }
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReduced(mq.matches);
    const on = (e: MediaQueryListEvent) => setReduced(e.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);

  const selected = selectedId ? DEMO_NODES.find((n) => n.id === selectedId) || null : null;
  const stateLabel: Record<DemoNode["state"], string> = {
    verified: t("viz.state_verified"), pending: t("viz.state_pending"), exposed: t("viz.state_exposed"), finding: t("viz.state_finding"), info: "Info",
  };
  const kindLabel: Record<DemoNode["kind"], string> = {
    core: t("viz.core"), domain: t("viz.node_domain"), subdomain: t("viz.node_sub"), ip: t("viz.node_ip"), service: t("viz.node_service"), cert: t("viz.node_cert"), dns: t("viz.node_dns"), repo: t("repos.title"),
  };

  return (
    <div className="hero-visual cfw-glow-ring" role="img" aria-label={t("viz.title")}>
      {webgl === false ? (
        <StaticFallback />
      ) : webgl === null ? (
        <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-500">{t("common.loading")}</div>
      ) : (
        <Canvas dpr={[1, 1.6]} camera={{ position: [0, 0.9, 8.4], fov: 42 }} frameloop={reduced ? "demand" : "always"} gl={{ antialias: true, powerPreference: "high-performance", alpha: true }} onPointerMissed={() => setSelectedId(null)}>
          <Scene selectedId={selectedId} onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))} onHover={setHover} autoRotate={autoRotate} reduced={reduced} />
        </Canvas>
      )}

      {/* Top badge */}
      <div className="pointer-events-none absolute left-4 top-4 flex flex-wrap gap-2 pr-4">
        <span className="cfw-chip !border-cyan-400/30 !text-cyan-100 !bg-slate-950/70 backdrop-blur">
          <span className="cfw-pulse inline-block h-1.5 w-1.5 rounded-full bg-cyan-300" />
          {t("viz.badge")}
        </span>
      </div>

      {/* Legend */}
      <div className="pointer-events-none absolute bottom-4 left-4 hidden max-w-[calc(100%-280px)] flex-wrap gap-x-4 gap-y-1.5 text-[11px] text-slate-300 sm:flex">
        {(Object.keys(STATE_COLOR) as DemoNode["state"][]).filter((s) => s !== "info").map((s) => (
          <span key={s} className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rounded-full" style={{ background: STATE_COLOR[s], boxShadow: `0 0 8px ${STATE_COLOR[s]}` }} />
            {stateLabel[s]}
          </span>
        ))}
      </div>

      {/* Controls */}
      <div className="absolute right-4 top-4 flex gap-2">
        <button type="button" onClick={() => setAutoRotate((v) => !v)} className="cfw-btn cfw-btn-sm !bg-slate-950/70 backdrop-blur" aria-pressed={autoRotate}>
          {t("viz.rotation")}: {autoRotate ? "on" : "off"}
        </button>
      </div>

      {/* Inspector */}
      <div className="absolute bottom-4 right-4 w-[260px] rounded-2xl border border-cyan-400/20 bg-slate-950/80 p-4 backdrop-blur-md">
        <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-300/80">{t("viz.panel_title")}</div>
        {selected ? (
          <div className="mt-2 space-y-1.5">
            <div className="flex items-center gap-2">
              <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: STATE_COLOR[selected.state] }} />
              <span className="cfw-mono text-[12px] text-slate-100">{selected.label}</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <span className="cfw-chip !text-[10px]">{kindLabel[selected.kind]}</span>
              <span className="cfw-chip !text-[10px] !border-cyan-400/25 !text-cyan-100">{stateLabel[selected.state]}</span>
            </div>
            <p className="text-[11.5px] leading-relaxed text-slate-300">{selected.detail}</p>
          </div>
        ) : (
          <p className="mt-2 text-[11.5px] leading-relaxed text-slate-400">{t("viz.panel_empty")}</p>
        )}
        <p className="mt-3 border-t border-white/5 pt-2 text-[10px] leading-relaxed text-slate-500">{t("viz.demo_note")}</p>
      </div>

      {/* Hover tooltip */}
      {hover && webgl !== false && (
        <div className="pointer-events-none absolute left-1/2 top-14 -translate-x-1/2 rounded-lg border border-cyan-400/25 bg-slate-950/85 px-3 py-1.5 text-[11px] text-cyan-50 backdrop-blur">
          {hover.label}
        </div>
      )}
      <p className="pointer-events-none absolute bottom-[70px] left-4 hidden text-[10.5px] text-slate-500 md:block">{t("viz.hint")}</p>
    </div>
  );
}
