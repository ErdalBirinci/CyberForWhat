// Secret-exposure detection rules. Values are always masked; only a salted fingerprint is stored.
import crypto from "node:crypto";
import { maskSecret, shannonEntropy } from "../util";
import type { Confidence, Severity } from "../scan-types";

export type SecretRule = {
  id: string;
  category: string;
  label: string;
  pattern: RegExp;
  severity: Severity;
  confidence: Confidence;
  valueGroup?: number;
  minEntropy?: number;
  remediation: string;
  provider: string;
};

export const SECRET_RULES: SecretRule[] = [
  { id: "private_key_block", category: "private_key", label: "Private key material", pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/, severity: "critical", confidence: "high", provider: "Cryptographic key", remediation: "Treat the key as compromised. Revoke associated certificates or keys and generate a new key pair. Remove the key from the repository and its history." },
  { id: "aws_access_key_id", category: "cloud_access_key", label: "AWS access key ID", pattern: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g, severity: "high", confidence: "high", provider: "AWS", remediation: "Deactivate the access key in AWS IAM immediately, review CloudTrail for misuse, and issue a replacement key through a secret manager." },
  { id: "aws_secret_access_key", category: "cloud_access_key", label: "AWS secret access key", pattern: /(?:aws_secret_access_key|aws_secret_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/g, severity: "critical", confidence: "high", minEntropy: 3.5, provider: "AWS", remediation: "Rotate the AWS secret access key in IAM immediately and review for unauthorized use." },
  { id: "github_pat", category: "access_token", label: "GitHub fine-grained personal access token", pattern: /\b(github_pat_[A-Za-z0-9_]{60,})\b/g, severity: "critical", confidence: "high", provider: "GitHub", remediation: "Revoke the token in GitHub settings (Settings → Developer settings → Tokens), review audit logs, and issue a new token stored in a secret manager." },
  { id: "github_token", category: "access_token", label: "GitHub token", pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,})\b/g, severity: "critical", confidence: "high", provider: "GitHub", remediation: "Revoke the token in GitHub settings immediately, review audit logs, and rotate." },
  { id: "gitlab_pat", category: "access_token", label: "GitLab personal access token", pattern: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g, severity: "critical", confidence: "high", provider: "GitLab", remediation: "Revoke the token in GitLab (User Settings → Access Tokens) and issue a new one." },
  { id: "slack_token", category: "access_token", label: "Slack token", pattern: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g, severity: "high", confidence: "high", provider: "Slack", remediation: "Revoke the token in the Slack API console and reinstall the app with a new token." },
  { id: "stripe_live_key", category: "api_key", label: "Stripe live secret key", pattern: /\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b/g, severity: "critical", confidence: "high", provider: "Stripe", remediation: "Roll the API key in the Stripe Dashboard immediately and review recent API activity." },
  { id: "stripe_test_key", category: "api_key", label: "Stripe test secret key", pattern: /\b(sk_test_[0-9a-zA-Z]{16,})\b/g, severity: "low", confidence: "high", provider: "Stripe", remediation: "Remove the test key from the repository. Test keys do not move real money but should not be public." },
  { id: "sendgrid_key", category: "api_key", label: "SendGrid API key", pattern: /\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})\b/g, severity: "high", confidence: "high", provider: "SendGrid", remediation: "Delete the API key in SendGrid and create a new restricted key." },
  { id: "twilio_key", category: "api_key", label: "Twilio API key", pattern: /\b(SK[0-9a-fA-F]{32})\b/g, severity: "high", confidence: "medium", minEntropy: 3.2, provider: "Twilio", remediation: "Delete the API key in the Twilio console and create a replacement." },
  { id: "google_api_key", category: "api_key", label: "Google API key", pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g, severity: "medium", confidence: "high", provider: "Google Cloud", remediation: "Restrict or delete the API key in Google Cloud Console and apply API and referrer restrictions." },
  { id: "npm_token", category: "access_token", label: "npm access token", pattern: /\b(npm_[A-Za-z0-9]{36})\b/g, severity: "high", confidence: "high", provider: "npm", remediation: "Revoke the token with `npm token revoke` and publish a new token stored as a CI secret." },
  { id: "db_connection_string", category: "database_credentials", label: "Database connection string with password", pattern: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:([^@\s/]{6,})@[^\s"']+)/gi, severity: "high", confidence: "high", provider: "Database", remediation: "Rotate the database password, remove the connection string from the repository and use environment secrets." },
  { id: "generic_secret_assignment", category: "service_credential", label: "Hard-coded credential", pattern: /(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|webhook[_-]?secret|password|passwd)\s*[:=]\s*["']([^"'\s]{12,})["']/gi, severity: "medium", confidence: "low", minEntropy: 3.6, provider: "Generic", remediation: "Move the credential to environment variables or a secret manager, rotate it, and remove it from repository history." },
  { id: "oauth_client_secret", category: "oauth_client_secret", label: "OAuth client secret", pattern: /(?:client[_-]?secret)\s*[:=]\s*["']([A-Za-z0-9_\-.]{16,})["']/gi, severity: "high", confidence: "medium", minEntropy: 3.5, provider: "OAuth provider", remediation: "Rotate the OAuth client secret at the identity provider and store it securely." },
];

const PLACEHOLDER_RE = /(example|changeme|change[_-]?me|your[_-]?|placeholder|dummy|sample|test[_-]?key|xxxx+|replace[_-]?me|insert[_-]?|redacted|not[_-]?a[_-]?real|\$\{|\{\{|<[a-z]+>)/i;

export type SecretDetection = {
  ruleId: string;
  category: string;
  label: string;
  severity: Severity;
  confidence: Confidence;
  provider: string;
  masked: string;
  fingerprint: string;
  line: number;
  entropy: number;
  remediation: string;
};

const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|pdf|zip|gz|tgz|bz2|xz|7z|rar|woff2?|ttf|eot|otf|mp[34]|mov|avi|webm|so|dll|exe|bin|class|jar|wasm|lock|svg|map)$/i;
const SKIP_NAMES = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|go\.sum|Cargo\.lock|\.min\.js|\.min\.css)$/i;

export function shouldSkipFile(path: string): boolean {
  return SKIP_EXT.test(path) || SKIP_NAMES.test(path);
}

export function isProbablyBinary(content: string): boolean {
  const sample = content.slice(0, 4000);
  return sample.includes("\u0000");
}

export function fingerprintSecret(value: string): string {
  return crypto.createHash("sha256").update("cfw-secret-fingerprint:" + value).digest("hex").slice(0, 24);
}

export function scanTextForSecrets(content: string, maxDetections = 50): SecretDetection[] {
  const out: SecretDetection[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  for (const rule of SECRET_RULES) {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : rule.pattern.flags + "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      if (m.index === re.lastIndex) re.lastIndex++;
      const rawValue = rule.id === "private_key_block" ? "PRIVATE KEY BLOCK" : (m[rule.valueGroup ?? 1] ?? m[0]);
      // For the db connection string we mask the whole URI portion containing credentials.
      const value = rule.id === "db_connection_string" ? m[1] : rawValue;
      if (!value || value.length < 8) continue;
      if (rule.id !== "private_key_block" && PLACEHOLDER_RE.test(value)) continue;
      const entropy = shannonEntropy(value);
      if (rule.minEntropy && entropy < rule.minEntropy) continue;
      // generic rule: skip values that are obviously paths or URLs without entropy
      if (rule.id === "generic_secret_assignment" && /^(https?:|\/|\.\/|\.\.\/)/.test(value)) continue;
      const line = content.slice(0, m.index).split("\n").length;
      const fp = fingerprintSecret(rule.id + ":" + value);
      if (seen.has(fp)) continue;
      seen.add(fp);
      let confidence: Confidence = rule.confidence;
      if (rule.id === "generic_secret_assignment" || rule.id === "oauth_client_secret") {
        confidence = entropy >= 4.3 ? "high" : entropy >= 3.9 ? "medium" : "low";
      }
      const masked = rule.id === "db_connection_string" ? maskDbUri(value) : maskSecret(value);
      out.push({
        ruleId: rule.id, category: rule.category, label: rule.label, severity: rule.severity, confidence,
        provider: rule.provider, masked, fingerprint: fp, line, entropy: Math.round(entropy * 100) / 100, remediation: rule.remediation,
      });
      if (out.length >= maxDetections) return out;
    }
  }
  return out;
}

function maskDbUri(uri: string): string {
  try {
    const u = new URL(uri);
    const pw = u.password ? "****" : "";
    return `${u.protocol}//${u.username}${pw ? ":" + pw : ""}@${u.host}${u.pathname}`;
  } catch {
    return "***";
  }
}
