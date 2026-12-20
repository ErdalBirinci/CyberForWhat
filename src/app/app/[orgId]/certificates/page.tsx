import { Lock } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { all } from "@/lib/db";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

type Cert = { id: number; hostname: string; port: number; issuer: string | null; subject: string | null; san_json: string; valid_from: string | null; valid_to: string | null; key_type: string | null; key_size: number | null; tls_versions_json: string; weak_protocols_json: string; cipher: string | null; self_signed: number; chain_valid: number | null; chain_errors: string | null; first_seen: string; last_seen: string; fingerprint_sha256: string };

export default async function CertificatesPage({ params }: { params: Promise<{ orgId: string }> }) {
  const orgId = Number((await params).orgId);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "assets.read");
  const { t } = await pageLocale();
  const demo = access.org.is_demo ? "" : " AND is_demo = 0";
  const certs = all<Cert>(`SELECT * FROM certificates WHERE org_id = ?${demo} ORDER BY (valid_to IS NULL), valid_to ASC`, orgId);
  const history = all<{ id: number; hostname: string; issuer: string | null; valid_to: string | null; change_type: string; observed_at: string }>(`SELECT id, hostname, issuer, valid_to, change_type, observed_at FROM certificate_history WHERE org_id = ? ORDER BY observed_at DESC LIMIT 30`, orgId);
  const now = Date.now();
  const daysOf = (c: Cert) => c.valid_to ? Math.floor((Date.parse(c.valid_to) - now) / 86400000) : null;
  const expired = certs.filter((c) => (daysOf(c) ?? 1) < 0).length;
  const expiring = certs.filter((c) => { const d = daysOf(c); return d !== null && d >= 0 && d <= 30; }).length;
  const valid = certs.length - expired - expiring;
  const timeline = certs.filter((c) => c.valid_to).slice(0, 12);

  return (
    <div className="space-y-5">
      <PageHeader title={t("certs.title")} sub={t("certs.subtitle")} icon={Lock} />
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="cfw-panel p-4"><div className="text-[11px] text-slate-400">{t("certs.valid")}</div><div className="mt-1 text-2xl font-bold text-emerald-300">{valid}</div></div>
        <div className="cfw-panel p-4"><div className="text-[11px] text-slate-400">{t("certs.expiring_soon")}</div><div className="mt-1 text-2xl font-bold text-amber-200">{expiring}</div></div>
        <div className="cfw-panel p-4"><div className="text-[11px] text-slate-400">{t("certs.expired")}</div><div className="mt-1 text-2xl font-bold text-rose-300">{expired}</div></div>
      </div>

      {timeline.length > 0 && (
        <div className="cfw-panel p-5">
          <h2 className="cfw-h3 mb-4">{t("certs.thresholds")} — {t("certs.valid_to")}</h2>
          <div className="space-y-3">
            {timeline.map((c) => {
              const d = daysOf(c) ?? 0;
              return (
                <div key={c.id}>
                  <div className="flex items-center justify-between gap-3 text-[12px]">
                    <span className="cfw-mono truncate text-slate-200">{c.hostname}:{c.port}</span>
                    <span className="flex items-center gap-2 text-slate-400"><span>{c.valid_to?.slice(0, 10)}</span><span className={`cfw-badge ${d < 0 ? "sev-critical" : d <= 14 ? "sev-critical" : d <= 30 ? "sev-high" : d <= 60 ? "sev-medium" : "sev-low"}`}>{d < 0 ? t("certs.expired") : `${d} ${t("certs.days_left").toLowerCase()}`}</span></span>
                  </div>
                  <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-800/80">
                    <div className="h-full rounded-full" style={{ width: `${Math.max(3, Math.min(100, (Math.max(d, 0) / 90) * 100))}%`, background: d <= 14 ? "#f43f5e" : d <= 30 ? "#fbbf24" : "#22d3ee" }} />
                  </div>
                </div>
              );
            })}
          </div>
          <p className="mt-4 text-[11px] text-slate-500">{t("certs.warn_note")}</p>
        </div>
      )}

      {certs.length === 0 ? <div className="cfw-panel p-8 text-center text-sm text-slate-500">{t("certs.no_certs")}</div> : (
        <div className="cfw-panel cfw-table-wrap">
          <table className="cfw-table">
            <thead><tr><th>{t("certs.hostname")}</th><th>{t("certs.issuer")}</th><th>{t("certs.valid_to")}</th><th>{t("certs.key")}</th><th>{t("certs.protocols")}</th><th>{t("certs.chain")}</th><th>{t("certs.self_signed")}</th><th>{t("certs.fingerprint")}</th></tr></thead>
            <tbody>
              {certs.map((c) => {
                const d = daysOf(c);
                const protocols = JSON.parse(c.tls_versions_json || "[]") as string[];
                const weak = JSON.parse(c.weak_protocols_json || "[]") as string[];
                return (
                  <tr key={c.id}>
                    <td><div className="cfw-mono text-[12px] text-slate-100">{c.hostname}:{c.port}</div><div className="mt-0.5 text-[10.5px] text-slate-500">{t("certs.subject")}: {c.subject || "—"}</div></td>
                    <td className="max-w-[200px] truncate text-[12px] text-slate-300">{c.issuer || "—"}</td>
                    <td className="cfw-mono text-[11.5px] text-slate-300">{c.valid_to ? c.valid_to.slice(0, 10) : "—"}{d !== null ? <span className={`cfw-badge ml-2 ${d < 0 ? "sev-critical" : d <= 14 ? "sev-critical" : d <= 30 ? "sev-high" : "sev-low"}`}>{d < 0 ? t("certs.expired") : `${d} d`}</span> : null}</td>
                    <td className="text-[11.5px] text-slate-300">{c.key_type || "—"}{c.key_size ? ` ${c.key_size}` : ""}</td>
                    <td className="text-[11.5px] text-slate-300">{protocols.join(", ") || "—"}{weak.length > 0 ? <div className="mt-0.5 text-rose-300">weak: {weak.join(", ")}</div> : null}</td>
                    <td className="text-[11.5px]">{c.chain_valid === 1 ? <span className="text-emerald-300">valid</span> : c.chain_valid === 0 ? <span className="text-rose-300" title={c.chain_errors || ""}>invalid</span> : <span className="text-slate-500">—</span>}</td>
                    <td className="text-[11.5px] text-slate-300">{c.self_signed ? t("common.yes") : t("common.no")}</td>
                    <td className="cfw-mono max-w-[140px] truncate text-[10.5px] text-slate-500">{c.fingerprint_sha256}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="cfw-panel p-5">
        <h2 className="cfw-h3 mb-3">{t("certs.history")}</h2>
        {history.length === 0 ? <p className="text-xs text-slate-500">{t("certs.no_certs")}</p> : (
          <div className="space-y-2.5">
            {history.map((h) => (
              <div key={h.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-white/5 pb-2.5 text-[12px] last:border-0 last:pb-0">
                <span className="cfw-mono text-slate-200">{h.hostname}</span>
                <span className="text-slate-400">{t(`certs.change.${h.change_type}`) || h.change_type}{h.valid_to ? ` · ${h.valid_to.slice(0, 10)}` : ""}</span>
                <span className="cfw-mono text-[10.5px] text-slate-500">{h.observed_at.slice(0, 16).replace("T", " ")}</span>
              </div>
            ))}
          </div>
        )}
      </div>
      <p className="text-[11px] text-slate-600">{t("certs.warn_note")}</p>
    </div>
  );
}
