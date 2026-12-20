import tls from "node:tls";
import crypto from "node:crypto";
import type { CertFacts, CertThresholds } from "../analyzers/tls";
import { analyzeCertificate, DEFAULT_CERT_THRESHOLDS } from "../analyzers/tls";
import type { CheckResult } from "../scan-types";
import { errored, skipped } from "../scan-types";

export type TlsInspection = {
  ok: boolean;
  error?: string;
  facts?: CertFacts;
  checks?: CheckResult[];
  probeLimitations?: string[];
};

type RawConn = { protocol: string | null; cipher: string | null; cert: tls.PeerCertificate; authorized: boolean; authorizationError: string | null };

function connectOnce(ip: string, servername: string, port: number, opts: { minVersion?: tls.SecureVersion; maxVersion?: tls.SecureVersion; timeout: number }): Promise<RawConn> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: ip, port, servername, rejectUnauthorized: false, timeout: opts.timeout,
      minVersion: opts.minVersion, maxVersion: opts.maxVersion,
      // SNI hostname is validated against the certificate by our analyzer; we pin the IP to prevent rebinding.
    });
    let done = false;
    const finish = (fn: () => void) => {
      if (done) return;
      done = true;
      socket.destroy();
      fn();
    };
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate(true);
      finish(() =>
        resolve({
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? null,
          cert,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        })
      );
    });
    socket.once("timeout", () => finish(() => reject(Object.assign(new Error("TLS connection timed out"), { code: "ETIMEDOUT" }))));
    socket.once("error", (err) => finish(() => reject(err)));
  });
}

function parseDate(v: string): string {
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? new Date(0).toISOString() : d.toISOString();
}

export async function inspectTls(ip: string, hostname: string, port: number, thresholds: CertThresholds = DEFAULT_CERT_THRESHOLDS): Promise<TlsInspection> {
  let main: RawConn;
  try {
    main = await connectOnce(ip, hostname, port, { timeout: 9000 });
  } catch (e: unknown) {
    const err = e as { code?: string; message?: string };
    const code = err.code || "ERR";
    if (["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH"].includes(code)) {
      return { ok: false, error: `Could not establish a TLS connection to ${hostname}:${port} (${code}).` };
    }
    return { ok: false, error: `TLS handshake failed for ${hostname}:${port} (${code}: ${(err.message || "").slice(0, 120)}).` };
  }
  const limitations: string[] = [];
  let x509: crypto.X509Certificate | null = null;
  try {
    if (main.cert?.raw) x509 = new crypto.X509Certificate(main.cert.raw);
  } catch {
    x509 = null;
  }
  const cert = main.cert || ({} as tls.PeerCertificate);
  const san: string[] = [];
  if (x509?.subjectAltName) {
    for (const part of x509.subjectAltName.split(/,\s*/)) {
      const v = part.replace(/^DNS:/i, "").trim();
      if (v) san.push(v);
    }
  } else if (cert.subjectaltname) {
    for (const part of cert.subjectaltname.split(/,\s*/)) san.push(part.replace(/^DNS:/i, "").trim());
  }
  let issuer = "";
  // The peer cert's own issuer field is the most reliable source.
  const ownIssuer = cert.issuer as unknown as Record<string, string> | undefined;
  if (ownIssuer && ownIssuer.O) issuer = `O=${ownIssuer.O}${ownIssuer.CN ? `, CN=${ownIssuer.CN}` : ""}`;
  else if (x509) issuer = x509.issuer.replace(/\n/g, ", ");

  const selfSigned = !!x509 && x509.subject === x509.issuer;
  let keyType: string | null = null;
  let keySize: number | null = null;
  if (x509) {
    try {
      const pub = x509.publicKey;
      keyType = pub.asymmetricKeyType || null;
      keySize = pub.asymmetricKeyDetails?.modulusLength ?? (keyType === "ed25519" || keyType === "ec" ? (pub.asymmetricKeyDetails?.namedCurve ? 256 : null) : null);
    } catch { /* key details unavailable */ }
  }

  // Probe supported protocol versions (bounded, one short handshake each). TLS 1.0/1.1 probes may be blocked by the client's OpenSSL policy.
  const versions: string[] = [];
  if (main.protocol) versions.push(main.protocol);
  const probes: { name: string; min: tls.SecureVersion; max: tls.SecureVersion }[] = [
    { name: "TLSv1", min: "TLSv1" as tls.SecureVersion, max: "TLSv1" as tls.SecureVersion },
    { name: "TLSv1.1", min: "TLSv1.1" as tls.SecureVersion, max: "TLSv1.1" as tls.SecureVersion },
    { name: "TLSv1.2", min: "TLSv1.2" as tls.SecureVersion, max: "TLSv1.2" as tls.SecureVersion },
    { name: "TLSv1.3", min: "TLSv1.3" as tls.SecureVersion, max: "TLSv1.3" as tls.SecureVersion },
  ];
  for (const p of probes) {
    if (versions.includes(p.name)) continue;
    try {
      const c = await connectOnce(ip, hostname, port, { minVersion: p.min, maxVersion: p.max, timeout: 5000 });
      if (c.protocol && !versions.includes(c.protocol)) versions.push(c.protocol);
      if (c.protocol === p.name && !versions.includes(p.name)) versions.push(p.name);
    } catch (e: unknown) {
      const msg = String((e as { message?: string })?.message || "");
      const code = String((e as { code?: string })?.code || "");
      if (/no protocols available|unsupported protocol|ECONNREFUSED|handshake/i.test(msg) && p.name !== "TLSv1" && p.name !== "TLSv1.1") {
        // Endpoint does not accept this version.
      } else if (p.name === "TLSv1" || p.name === "TLSv1.1") {
        if (/no protocols available/i.test(code + " " + msg)) limitations.push(`${p.name} probe could not be attempted: the scanner's TLS library disables this legacy version.`);
      }
    }
  }

  const facts: CertFacts = {
    hostname,
    subject: x509 ? x509.subject.replace(/\n/g, ", ") : cert.subject ? Object.entries(cert.subject as unknown as Record<string, string>).map(([k, v]) => `${k}=${v}`).join(", ") : "",
    issuer,
    san,
    validFrom: parseDate(x509?.validFrom || cert.valid_from || ""),
    validTo: parseDate(x509?.validTo || cert.valid_to || ""),
    fingerprintSha256: (x509?.fingerprint256 || cert.fingerprint256 || "").replace(/:/g, "").toLowerCase(),
    serial: x509?.serialNumber || cert.serialNumber || "",
    keyType,
    keySize,
    selfSigned,
    chainValid: main.authorized,
    chainError: main.authorizationError,
    tlsVersions: versions.sort(),
    cipher: main.cipher,
    protocol: main.protocol,
  };
  const checks = analyzeCertificate(facts, thresholds);
  if (limitations.length) {
    checks.push({ module: "tls", check: `tls_probe_limits:${hostname}`, status: "skipped", summary: limitations.join(" "), details: { limitations } });
  }
  return { ok: true, facts, checks, probeLimitations: limitations.length ? limitations : undefined };
}

export function tlsFailureCheck(hostname: string, port: number, error: string): CheckResult[] {
  // Distinguish "no TLS service" from "TLS error": we cannot know without a plain TCP connect, so report honestly as an error check.
  return [errored("tls", `tls:${hostname}`, error, { port }), skipped("tls", `certificate:${hostname}`, "Certificate checks were not completed because the TLS connection failed.")];
}
