# CyberForWhat

External Attack Surface Management (EASM) platform: discover internet-facing assets, assess DNS / email / TLS / HTTP / network / secret exposure, manage findings and remediation, monitor changes, and generate reports.

**Discover What Is Exposed. Understand What Matters. Fix What Puts You at Risk.**

Project page (static overview on GitHub Pages): https://erdalbirinci.github.io/CyberForWhat/

> GitHub Pages hosts only the static project overview (`docs/index.html`). The full application needs a Node.js/Bun server and a SQLite database, so it does not run on GitHub Pages. Run it locally with the commands below. Rebuild the project page with `bun run scripts/build-pages.ts`.

## Stack

- Next.js 15 (App Router) + React 19 + TypeScript + Tailwind CSS v4
- Three.js / React Three Fiber (3D hero), d3-force (asset graph), Recharts (dashboard charts)
- SQLite through the built-in `node:sqlite` module (`data/cyberforwhat.db`)
- Custom auth (scrypt, opaque sessions, TOTP MFA), custom RBAC, in-process job worker and scheduler

## Run

```bash
bun install
bun run scripts/seed.ts      # plans, default settings, fictional demo organization
bun run dev                  # http://127.0.0.1:3000 (set -p if the port is busy)
bun run tests/run.ts         # automated tests
bun run build                # production build
```

Environment variables (all optional):

| Variable | Purpose |
| --- | --- |
| `CFW_DATA_DIR` | Folder for the SQLite file (default `data/`) |
| `CFW_ADMIN_PASSWORD`, `CFW_DEMO_PASSWORD` | Seed passwords |
| `CFW_EMAIL_PROVIDER` / email provider keys | Enables real email delivery; when unset, emails go to `outbox_emails` with status `unconfigured` and reset/verify links are returned directly |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | Optional external AI provider. Without it the assistant runs local rules only (`local_rules`) |
| `SLACK_WEBHOOK_URL`, `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `GITHUB_TOKEN` | Optional integration credentials; integrations without credentials show as `not_configured` |
| `STRIPE_SECRET_KEY` | Payment provider is shown as available only when the admin sets `payment_provider = stripe` **and** this key exists |

## Demo accounts (after seeding)

| Role | Email | Password |
| --- | --- | --- |
| Organization owner (demo org) | `demo@cyberforwhat.example` | `DemoAccess!2026` |
| Security engineer (demo org) | `engineer@cyberforwhat.example` | `DemoAccess!2026` |
| Platform administrator | `admin@cyberforwhat.example` | `AdminAccess!2026` |

The demo organization **Nordic Digital Systems Oy** contains only fictional data (`*.nordicdigital.example`, RFC 5737 `203.0.113.x`). Every demo record is marked `is_demo = 1`, is always labeled as demo in the UI, and is refused by the scan API.

## Safety rules enforced in code

- No scan without a verified, unexpired domain (DNS TXT / CNAME / HTTP challenge) or an approved, documented public IP range (90-day expiry).
- Every scanner re-validates scope at execution time, pins the resolved public IP in TLS/HTTP requests (no DNS rebinding), rejects private/reserved IPs, and never follows cross-host redirects.
- Network checks run only against approved CIDR ranges and verified IP assets. No exploitation, brute force, credential use, stealth or DoS behavior.
- Discovered subdomains stay `pending` and are never actively scanned until approved.
- Secrets from public repositories are masked (`ghp_****7X2`), never tested, and never shown in full.
- The platform is read-only toward customer infrastructure. The emergency scan kill switch is in the admin panel.
- Multi-tenant isolation is enforced in every API and page through `requireOrg` / `requirePageOrg`. Platform-admin and MSP access to customer organizations is audited.
- Unavailable checks stay `unavailable` / `skipped` / `error`; they are never reported as passed.

## Honest limitations of this installation

- Payments are **not** enabled: plan changes are made by a platform administrator. No payment success is claimed.
- Email delivery requires a provider; without one, links are returned directly and outbox entries show `unconfigured`.
- AI analysis uses local, deterministic rules from stored findings unless `OPENAI_API_KEY` is set. Only a redacted summary is sent externally, and organizations can disable AI in settings.
- Direct SIEM forwarding is not implemented; the HTTPS webhook is the supported outbound integration.
- Jira / GitHub issue / Slack actions depend on server credentials and are reported as `not_configured` until those exist.
- The security posture score is an internal weighted indicator, not a certification or guarantee.

## Tests

`tests/run.ts` covers RBAC, hashing/TOTP, SSRF/IP/CIDR validation, SPF/DMARC/DKIM/TLS/HTTP/security.txt/secret analyzers, risk scoring, tenancy/scope/expiry rules, worker refusal of unverified and demo targets, scoring, report rendering (PDF/DOCX/XLSX/CSV/JSON, localized, reproducible), i18n parity across the seven languages, the assistant and the scheduler.
