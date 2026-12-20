// TLS / certificate analyzers (pure logic).
import type { CheckResult, FindingDraft } from "../scan-types";

export type CertFacts = {
  hostname: string;
  subject: string;
  issuer: string;
  san: string[];
  validFrom: string;
  validTo: string;
  fingerprintSha256: string;
  serial: string;
  keyType?: string | null;
  keySize?: number | null;
  selfSigned: boolean;
  chainValid: boolean | null;
  chainError?: string | null;
  tlsVersions: string[];
  cipher?: string | null;
  protocol?: string | null;
};

export type CertThresholds = { warn90: number; warn60: number; warn30: number; warn14: number; warn7: number };

export const DEFAULT_CERT_THRESHOLDS: CertThresholds = { warn90: 90, warn60: 60, warn30: 30, warn14: 14, warn7: 7 };

export function hostnameMatchesCert(hostname: string, cert: { san: string[]; subject: string }): boolean {
  const host = hostname.toLowerCase();
  const names = cert.san.map((s) => s.replace(/^DNS:/i, "").toLowerCase()).filter(Boolean);
  const cn = cert.subject.match(/CN=([^,]+)/i)?.[1]?.toLowerCase();
  if (!names.length && cn) names.push(cn);
  return names.some((n) => {
    if (n === host) return true;
    if (n.startsWith("*.")) {
      const suffix = n.slice(2);
      if (!host.endsWith("." + suffix)) return false;
      const label = host.slice(0, host.length - suffix.length - 1);
      return label.length > 0 && !label.includes(".");
    }
    return false;
  });
}

export function daysUntilDate(iso: string, now = new Date()): number {
  return Math.floor((Date.parse(iso) - now.getTime()) / 86400000);
}

export function analyzeCertificate(f: CertFacts, thresholds: CertThresholds = DEFAULT_CERT_THRESHOLDS, now = new Date()): CheckResult[] {
  const checks: CheckResult[] = [];
  const findings: FindingDraft[] = [];
  const fp = f.fingerprintSha256.slice(0, 16) + "…";
  const baseEvidence = `Certificate for ${f.hostname}: subject="${f.subject}" issuer="${f.issuer}" valid ${f.validFrom.slice(0, 10)} to ${f.validTo.slice(0, 10)} fingerprint SHA-256 ${fp}`;

  // Hostname match
  if (!hostnameMatchesCert(f.hostname, { san: f.san, subject: f.subject })) {
    findings.push({
      module: "tls", code: "tls_hostname_mismatch", category: "tls_weakness", title: "Certificate does not match hostname", severity: "high", confidence: "high",
      description: `The certificate presented by ${f.hostname} does not include this hostname in its Subject Alternative Names.`,
      businessImpact: "Browsers and API clients show security warnings and may refuse connections.", technicalImpact: "X.509 hostname verification fails.",
      exploitability: "moderate", evidence: `${baseEvidence}; SAN: ${f.san.join(", ") || "(none)"}`,
      remediation: "Install a certificate that includes this hostname in its SAN list.",
      remediationSteps: ["Request a certificate for the correct hostname(s).", "Deploy it on the server.", "Re-scan."], references: ["RFC 6125"],
    });
  }

  // Expiry
  const days = daysUntilDate(f.validTo, now);
  if (days < 0) {
    findings.push({
      module: "tls", code: "tls_cert_expired", category: "certificate_expiration", title: "TLS certificate has expired", severity: "critical", confidence: "high",
      description: `The certificate expired ${Math.abs(days)} day(s) ago on ${f.validTo.slice(0, 10)}.`,
      businessImpact: "Users cannot connect securely; browsers display full-page warnings and API clients reject the connection.",
      technicalImpact: "Certificate validity period has ended.", exploitability: "easy", evidence: baseEvidence,
      remediation: "Renew and deploy the certificate immediately, then verify the renewal automation.",
      remediationSteps: ["Renew the certificate with your CA or ACME client.", "Deploy the full chain on all endpoints.", "Verify the expiry date with a re-scan.", "Check auto-renewal configuration."], references: ["CA/B Forum Baseline Requirements"],
    });
  } else {
    const sev = days <= thresholds.warn7 ? "critical" : days <= thresholds.warn14 ? "high" : days <= thresholds.warn30 ? "medium" : days <= thresholds.warn60 ? "low" : days <= thresholds.warn90 ? "info" : null;
    if (sev) {
      findings.push({
        module: "tls", code: `tls_cert_expiring:${days <= 7 ? "7" : days <= 14 ? "14" : days <= 30 ? "30" : days <= 60 ? "60" : "90"}`, category: "certificate_expiration",
        title: `TLS certificate expires in ${days} day(s)`, severity: sev, confidence: "high",
        description: `The certificate for ${f.hostname} expires on ${f.validTo.slice(0, 10)} (${days} day(s) from the assessment date).`,
        businessImpact: days <= 30 ? "An outage of HTTPS services is likely if renewal is not completed in time." : "Plan certificate renewal before the expiry date.",
        technicalImpact: "Certificate approaches end of validity.", exploitability: "unknown", evidence: baseEvidence,
        remediation: "Renew the certificate and confirm automated renewal is working.",
        remediationSteps: ["Renew via your CA or ACME client.", "Deploy the certificate and chain.", "Re-scan to verify the new expiry date."], references: ["CA/B Forum Baseline Requirements"],
      });
    }
  }
  if (days >= 0 && days < 15 && f.validFrom && daysUntilDate(f.validFrom, now) > 0) {
    findings.push({
      module: "tls", code: "tls_cert_not_yet_valid", category: "certificate_expiration", title: "Certificate is not yet valid", severity: "high", confidence: "high",
      description: `The certificate validity starts on ${f.validFrom.slice(0, 10)}, which is in the future.`,
      businessImpact: "Clients with correct clocks reject the certificate.", technicalImpact: "Certificate notBefore is in the future.", exploitability: "unknown", evidence: baseEvidence,
      remediation: "Check server clock and deploy a certificate with the correct validity period.", remediationSteps: ["Verify system time on the server.", "Re-issue the certificate."], references: ["RFC 5280"],
    });
  }

  // Self-signed
  if (f.selfSigned) {
    findings.push({
      module: "tls", code: "tls_self_signed", category: "tls_weakness", title: "Self-signed certificate in use", severity: "high", confidence: "high",
      description: `${f.hostname} presents a self-signed certificate that is not issued by a trusted CA. This may also indicate an intercepting proxy or an unintended default configuration.`,
      businessImpact: "Clients cannot verify the server identity and may be exposed to interception if they bypass warnings.",
      technicalImpact: "Untrusted self-signed X.509 certificate.", exploitability: "difficult", evidence: baseEvidence,
      remediation: "Replace the self-signed certificate with one issued by a publicly trusted CA (for example via ACME).",
      remediationSteps: ["Obtain a certificate from a trusted CA.", "Install the certificate and intermediate chain.", "Remove or restrict any test service using self-signed certificates."], references: ["RFC 8446"],
    });
  }

  // Chain
  if (f.chainValid === false && !f.selfSigned) {
    findings.push({
      module: "tls", code: "tls_chain_invalid", category: "tls_weakness", title: "Certificate chain could not be validated", severity: "high", confidence: "medium",
      description: `The certificate chain presented by ${f.hostname} failed validation: ${f.chainError || "unknown error"}.`,
      businessImpact: "Clients may reject the connection or show warnings.", technicalImpact: "Incomplete or untrusted chain.", exploitability: "unknown", evidence: `${baseEvidence}; chain error: ${f.chainError || "unknown"}`,
      remediation: "Install the complete intermediate certificate chain from your CA.",
      remediationSteps: ["Download the intermediate certificates from your CA.", "Configure the server to send the full chain.", "Re-scan."], references: ["RFC 8446 §4.4.2"],
    });
  }

  // Key strength
  if (f.keyType === "rsa" && typeof f.keySize === "number") {
    if (f.keySize < 2048) {
      findings.push({
        module: "tls", code: "tls_weak_key", category: "tls_weakness", title: `RSA key is weak (${f.keySize} bits)`, severity: f.keySize < 1024 ? "critical" : "high", confidence: "high",
        description: `The certificate public key is a ${f.keySize}-bit RSA key. Current standards require at least 2048 bits.`,
        businessImpact: "The certificate offers reduced cryptographic strength.", technicalImpact: `RSA-${f.keySize} public key.`, exploitability: "difficult", evidence: `${baseEvidence}; key: RSA ${f.keySize} bits`,
        remediation: "Re-issue the certificate with an RSA 2048+ or ECDSA P-256 key.", remediationSteps: ["Generate a new key pair (RSA 2048+ or ECDSA P-256).", "Re-issue and deploy the certificate."], references: ["NIST SP 800-57", "CA/B Forum Baseline Requirements"],
      });
    }
  }

  // Protocol versions
  const weak = f.tlsVersions.filter((v) => v === "TLSv1" || v === "TLSv1.1");
  if (weak.length) {
    findings.push({
      module: "tls", code: "tls_weak_protocols", category: "tls_weakness", title: `Deprecated TLS protocol version(s) supported: ${weak.join(", ")}`, severity: "high", confidence: "high",
      description: `${f.hostname} accepts ${weak.join(" and ")}. These protocol versions are deprecated by RFC 8996 and have known weaknesses.`,
      businessImpact: "Clients and servers may negotiate outdated cryptography, weakening confidentiality.", technicalImpact: "TLS 1.0/1.1 enabled.", exploitability: "moderate",
      evidence: `${baseEvidence}; negotiated versions accepted: ${f.tlsVersions.join(", ")}`,
      remediation: "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or newer (prefer TLS 1.3).",
      remediationSteps: ["Update the server TLS configuration to a minimum of TLS 1.2.", "Test that legacy clients are not broken.", "Re-scan to confirm."], references: ["RFC 8996", "PCI DSS 4.0"],
    });
  }
  if (f.tlsVersions.length && !f.tlsVersions.some((v) => v === "TLSv1.3" || v === "TLSv1.2")) {
    findings.push({
      module: "tls", code: "tls_no_modern_protocol", category: "tls_weakness", title: "No modern TLS version offered", severity: "high", confidence: "medium",
      description: "The endpoint does not accept TLS 1.2 or TLS 1.3.",
      businessImpact: "Modern clients may fail to connect.", technicalImpact: "No TLS 1.2/1.3 support.", exploitability: "unknown", evidence: baseEvidence,
      remediation: "Enable TLS 1.2 and TLS 1.3 on the endpoint.", remediationSteps: ["Update server TLS settings.", "Re-scan."], references: ["RFC 8996"],
    });
  }

  const status = findings.length ? "finding" : "ok";
  checks.push({
    module: "tls", check: `tls:${f.hostname}`, status,
    summary: findings.length ? findings.map((x) => x.title).join("; ") : `Certificate valid for ${Math.max(days, 0)} more day(s); protocols: ${f.tlsVersions.join(", ") || "not determined"}.`,
    findings: findings.length ? findings : undefined,
    details: { cert: { ...f, daysRemaining: days } },
  });
  return checks;
}
