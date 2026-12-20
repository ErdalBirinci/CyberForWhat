import net from "node:net";
import tls from "node:tls";
import type { CheckResult, FindingDraft, Severity } from "../scan-types";
import { finding, ok, info, skipped, errored } from "../scan-types";

export type PortDef = { port: number; service: string; category: string; risk: Severity | null; note?: string };

export const PORT_CATALOG: PortDef[] = [
  { port: 80, service: "http", category: "web", risk: null },
  { port: 443, service: "https", category: "web", risk: null },
  { port: 8000, service: "http-alt", category: "web", risk: null },
  { port: 8080, service: "http-proxy", category: "web", risk: null },
  { port: 8443, service: "https-alt", category: "web", risk: null },
  { port: 8888, service: "http-alt", category: "web", risk: null },
  { port: 3000, service: "http-alt", category: "web", risk: null },
  { port: 22, service: "ssh", category: "remote_admin", risk: "low", note: "Remote administration service reachable from the internet" },
  { port: 3389, service: "rdp", category: "remote_admin", risk: "high", note: "Remote Desktop Protocol reachable from the internet" },
  { port: 5900, service: "vnc", category: "remote_admin", risk: "high", note: "VNC remote desktop reachable from the internet" },
  { port: 5985, service: "winrm-http", category: "remote_admin", risk: "high", note: "WinRM over plain HTTP reachable from the internet" },
  { port: 5986, service: "winrm-https", category: "remote_admin", risk: "medium", note: "WinRM over HTTPS reachable from the internet" },
  { port: 23, service: "telnet", category: "remote_admin", risk: "high", note: "Telnet sends credentials in cleartext" },
  { port: 25, service: "smtp", category: "mail", risk: null },
  { port: 465, service: "smtps", category: "mail", risk: null },
  { port: 587, service: "submission", category: "mail", risk: null },
  { port: 993, service: "imaps", category: "mail", risk: null },
  { port: 995, service: "pop3s", category: "mail", risk: null },
  { port: 110, service: "pop3", category: "mail", risk: "medium", note: "Unencrypted POP3 mail access exposed" },
  { port: 143, service: "imap", category: "mail", risk: "medium", note: "Unencrypted IMAP mail access exposed" },
  { port: 21, service: "ftp", category: "file_transfer", risk: "high", note: "FTP sends credentials and data in cleartext" },
  { port: 445, service: "smb", category: "file_transfer", risk: "high", note: "SMB file sharing reachable from the internet" },
  { port: 139, service: "netbios-ssn", category: "file_transfer", risk: "high", note: "NetBIOS session service reachable from the internet" },
  { port: 2049, service: "nfs", category: "file_transfer", risk: "high", note: "NFS reachable from the internet" },
  { port: 3306, service: "mysql", category: "database", risk: "high", note: "MySQL database reachable from the internet" },
  { port: 5432, service: "postgresql", category: "database", risk: "high", note: "PostgreSQL database reachable from the internet" },
  { port: 1433, service: "mssql", category: "database", risk: "high", note: "Microsoft SQL Server reachable from the internet" },
  { port: 1521, service: "oracle-tns", category: "database", risk: "high", note: "Oracle database listener reachable from the internet" },
  { port: 6379, service: "redis", category: "database", risk: "high", note: "Redis reachable from the internet" },
  { port: 27017, service: "mongodb", category: "database", risk: "high", note: "MongoDB reachable from the internet" },
  { port: 9200, service: "elasticsearch", category: "database", risk: "high", note: "Elasticsearch HTTP API reachable from the internet" },
  { port: 11211, service: "memcached", category: "database", risk: "high", note: "Memcached reachable from the internet" },
  { port: 5984, service: "couchdb", category: "database", risk: "high", note: "CouchDB reachable from the internet" },
  { port: 2375, service: "docker-api", category: "infrastructure", risk: "critical", note: "Docker Engine API without TLS exposed; often allows unauthenticated host control" },
  { port: 2376, service: "docker-api-tls", category: "infrastructure", risk: "high", note: "Docker Engine API reachable from the internet" },
  { port: 2379, service: "etcd", category: "infrastructure", risk: "high", note: "etcd key-value store reachable from the internet" },
  { port: 6443, service: "kubernetes-api", category: "infrastructure", risk: "medium", note: "Kubernetes API server reachable from the internet" },
  { port: 10250, service: "kubelet", category: "infrastructure", risk: "high", note: "Kubelet API reachable from the internet" },
  { port: 8500, service: "consul", category: "infrastructure", risk: "medium", note: "Consul HTTP API reachable from the internet" },
  { port: 9090, service: "prometheus", category: "infrastructure", risk: "low", note: "Prometheus monitoring interface reachable from the internet" },
  { port: 1194, service: "openvpn", category: "vpn", risk: null },
];

export const PORT_PROFILES: Record<string, number[]> = {
  web: [80, 443, 8080, 8443, 8000, 8888],
  remote_admin: [22, 23, 3389, 5900, 5985, 5986],
  mail: [25, 110, 143, 465, 587, 993, 995],
  database: [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 5984],
  file: [21, 139, 445, 2049],
  infrastructure: [2375, 2376, 2379, 6443, 8500, 9090, 10250],
  full_safe: PORT_CATALOG.map((p) => p.port),
};

export const TLS_PORTS = new Set([443, 465, 587, 636, 993, 995, 2376, 5986, 6443, 8443, 9443]);

export type OpenPort = { port: number; service: string; category: string; protocol: "tcp"; banner: string | null };

function tcpProbe(ip: string, port: number, timeoutMs = 3000): Promise<{ open: boolean; banner: string | null; error?: string }> {
  return new Promise((resolve) => {
    const socket = net.connect({ host: ip, port });
    let settled = false;
    let data = "";
    const done = (r: { open: boolean; banner: string | null; error?: string }) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(r);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => {
      if (TLS_PORTS.has(port)) {
        socket.destroy();
        const t = tls.connect({ host: ip, port, rejectUnauthorized: false, servername: undefined, timeout: timeoutMs }, () => {
          const c = t.getPeerCertificate();
          const cn = (c?.subject as unknown as Record<string, string>)?.CN || "";
          t.destroy();
          done({ open: true, banner: cn ? `TLS certificate CN=${cn}` : "TLS service" });
        });
        t.once("timeout", () => { t.destroy(); done({ open: true, banner: "TLS service (handshake timeout)" }); });
        t.once("error", () => { t.destroy(); done({ open: true, banner: null }); });
        return;
      }
      // Passive banner read only. No protocol commands are sent.
      socket.on("data", (chunk) => {
        data += chunk.toString("latin1").slice(0, 200);
        done({ open: true, banner: data.replace(/[\r\n]+/g, " ").trim().slice(0, 120) || null });
      });
      setTimeout(() => done({ open: true, banner: data ? data.replace(/[\r\n]+/g, " ").trim().slice(0, 120) : null }), 900);
    });
    socket.once("timeout", () => done({ open: false, banner: null, error: "timeout" }));
    socket.once("error", (e: NodeJS.ErrnoException) => done({ open: false, banner: null, error: e.code || "error" }));
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Controlled, rate-limited TCP connect scan against one authorized IP. Passive banner read only. */
export async function scanPorts(ip: string, profile: string, opts: { concurrency?: number; delayMs?: number; timeoutMs?: number; maxPorts?: number } = {}): Promise<{ open: OpenPort[]; attempted: number; closed: number; errors: number; profile: string }> {
  const ports = (PORT_PROFILES[profile] || PORT_PROFILES.web).slice(0, opts.maxPorts ?? 40);
  const concurrency = Math.max(1, Math.min(opts.concurrency ?? 5, 8));
  const delayMs = opts.delayMs ?? 30;
  const timeoutMs = opts.timeoutMs ?? 3000;
  const open: OpenPort[] = [];
  let closed = 0;
  let errors = 0;
  let idx = 0;
  async function worker() {
    while (idx < ports.length) {
      const port = ports[idx++];
      await sleep(delayMs);
      const r = await tcpProbe(ip, port, timeoutMs);
      if (r.open) {
        const def = PORT_CATALOG.find((p) => p.port === port);
        open.push({ port, service: def?.service || "unknown", category: def?.category || "other", protocol: "tcp", banner: r.banner });
      } else if (r.error === "timeout") errors++;
      else closed++;
    }
  }
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  open.sort((a, b) => a.port - b.port);
  return { open, attempted: ports.length, closed, errors, profile };
}

export function networkChecks(ip: string, hostname: string | null, open: OpenPort[], meta: { attempted: number; closed: number; errors: number; profile: string; assetLabelForFindings?: string }): CheckResult[] {
  const checks: CheckResult[] = [];
  const assetLabel = hostname || ip;
  checks.push(info("network", `ports:${assetLabel}`, `Port assessment (profile ${meta.profile}): ${open.length} open, ${meta.closed} closed, ${meta.errors} timed out of ${meta.attempted} ports attempted.`, { ip, open, profile: meta.profile, closed: meta.closed, errors: meta.errors }));
  for (const o of open) {
    const def = PORT_CATALOG.find((p) => p.port === o.port);
    if (!def || !def.risk) {
      if (!def) {
        checks.push(finding("network", `port:${assetLabel}:${o.port}`, {
          code: `net_unknown_port:${o.port}`, category: "network_exposure", title: `Unknown service on TCP port ${o.port}`, severity: "low", confidence: "medium",
          description: `TCP port ${o.port} on ${assetLabel} (${ip}) accepted connections. The service is not in the standard catalogue.${o.banner ? ` Banner: "${o.banner}"` : ""}`,
          businessImpact: "Unidentified internet-facing services increase the attack surface and should be reviewed.",
          technicalImpact: "Open TCP port on verified host.", exploitability: "unknown", evidence: JSON.stringify({ ip, port: o.port, service: o.service, banner: o.banner }),
          remediation: "Identify the process listening on this port and close it or restrict access with firewall rules if it is not required.",
          remediationSteps: ["Identify the service owner.", "Restrict access to known management networks.", "Close the port if it is not needed."], references: ["CIS Controls 4.8"], assetLabel: `${ip}:${o.port}`,
        }));
      }
      continue;
    }
    const evidence = JSON.stringify({ ip, port: o.port, service: o.service, banner: o.banner || null, category: def.category });
    const isHigh = def.risk === "high" || def.risk === "critical";
    const f: FindingDraft = {
      code: `net_exposed_service:${def.service}:${o.port}`, category: "network_exposure",
      title: `${def.note || def.service} (TCP ${o.port})${def.risk === "critical" ? "" : ""}`, severity: def.risk, confidence: "high",
      description: `TCP port ${o.port} (${def.service}) on ${ip}${hostname && hostname !== ip ? ` (${hostname})` : ""} accepts connections from the internet.${o.banner ? ` Service banner: "${o.banner.slice(0, 80)}".` : ""} ${def.note || ""}`.trim(),
      businessImpact: isHigh ? "A service that should be internal is reachable by anyone on the internet. This expands the attack surface and may lead to unauthorised access if the service is not hardened or authenticated." : "Review whether this service must be reachable from the internet.",
      technicalImpact: def.category === "database" ? "Database protocol reachable from the internet." : def.category === "remote_admin" ? "Remote administration protocol reachable from the internet." : "Additional internet-facing service.",
      exploitability: def.risk === "critical" ? "easy" : isHigh ? "moderate" : "unknown",
      evidence,
      remediation: def.category === "database" ? `Remove public access to port ${o.port}. Restrict it to application networks, require VPN/bastion access, and confirm authentication is enabled.` : `Restrict port ${o.port} with firewall, security group or network ACL rules to trusted management networks. Disable the service if it is not needed.`,
      remediationSteps: ["Confirm the service owner and business need.", "Restrict the port to allow-listed source networks.", "Enable strong authentication and encrypted transport.", "Re-scan to confirm closure or restriction."],
      references: def.category === "database" ? ["CIS Controls 4.1", "CIS Controls 4.4", "CIS Controls 12.2"] : ["CIS Controls 4.4", "CIS Controls 4.8"],
      assetLabel: `${ip}:${o.port}`,
    };
    checks.push({ module: "network", check: `port:${assetLabel}:${o.port}`, status: "finding", summary: f.title, findings: [f], details: { ip, port: o.port, service: o.service, banner: o.banner, category: def.category } });
  }
  return checks;
}

export function networkSkipped(reason: string): CheckResult[] {
  return [skipped("network", "ports", reason)];
}

export function networkError(reason: string): CheckResult[] {
  return [errored("network", "ports", reason), ok("network", "network_scope", "No ports were assessed.")];
}
