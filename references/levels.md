# Aegis defense levels

Each level includes every item of the levels below it. For new work, apply the items that the change touches. For a full audit, walk the whole list for the site's level and end with the audit scorecard at the end of this file. Each item names the reference that explains how.

Contents: choosing a level, Level 1 Hoplite, Level 2 Phalanx, Level 3 Spartan, Level 4 Titan, Level 5 Olympus, add-ons, OWASP Top 10:2025 map, audit scorecard.

## Choosing a level

- Ask: if this site were breached tomorrow, who would be hurt and how badly? Pick by data and impact, not by traffic or size.
- Brochure or static site: Level 1. Anyone logs in (even only the admin): Level 2. Money or personal data: Level 3. Software sold to or run for many customers: Level 4. Finance, health, government, or a target worth a determined attacker's time: Level 5.
- One site can mix levels (public pages at Level 1, admin and payments at Level 3). Anything that shares a database, server, session, or deploy pipeline with the sensitive part inherits its level.
- Between two levels, take the higher one for anything that touches money or other people's data.

## Level 1 · Hoplite (every website)

- [ ] HTTPS everywhere, HTTP redirects to HTTPS, HSTS sent (`browser-defenses.md`, `config-deploy.md`)
- [ ] Security headers: `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, frame protection, `Cross-Origin-Opener-Policy`; version banners hidden (`browser-defenses.md`, `assets/nginx/security.conf`)
- [ ] Debug off in production and custom error pages (`config-deploy.md`)
- [ ] `/.env`, `/.git/`, logs, backups, and developer tools unreachable; the web root is only the public folder (`config-deploy.md`)
- [ ] Secrets only in environment variables, `.env` in `.gitignore`, leaked keys rotated (`config-deploy.md`)
- [ ] Forms validated on the server, CSRF tokens on, output escaped (`injection-xss-ssrf.md`, `browser-defenses.md`)
- [ ] Contact and signup forms: honeypot, rate limit, and Turnstile or another CAPTCHA once abuse appears (`api-abuse.md`)
- [ ] Supported runtime and framework versions; `composer audit` and `npm audit` free of critical and high findings (`dependencies.md`)
- [ ] Admin login with a unique strong password, a rate limit, and no default accounts (`auth-sessions.md`)
- [ ] Automatic, encrypted, off-server backups with a tested restore (`config-deploy.md`)
- [ ] MFA and transfer lock on the domain registrar; SPF, DKIM, and DMARC on sending domains (`config-deploy.md`)

## Level 2 · Phalanx (logins or an admin panel)

- [ ] Passwords hashed with Argon2id or bcrypt, length-based rules, breached-password check (`auth-sessions.md`)
- [ ] Login limits per account and per IP, generic errors, no account enumeration on login, signup, or reset (`auth-sessions.md`, `api-abuse.md`)
- [ ] Session cookies `HttpOnly`, `Secure`, `SameSite`; session regenerated at login; real logout; timeouts; other sessions ended on password change (`auth-sessions.md`)
- [ ] Password reset tokens random, hashed, single-use, and expiring; links built from the app URL (`auth-sessions.md`)
- [ ] Authorization on every request and every record, deny by default (`access-control.md`)
- [ ] Mass assignment blocked; roles, owners, tenants, prices, and statuses never client-settable (`access-control.md`)
- [ ] Roles mapped to permissions in one place, checked by permission name (`access-control.md`)
- [ ] Uploads checked by content and size, renamed, stored privately, images re-encoded, SVG handled deliberately (`file-uploads.md`)
- [ ] Content Security Policy, in report-only mode first, then enforced (`browser-defenses.md`)
- [ ] Security events logged without secrets (`logging-monitoring.md`)
- [ ] Access-control tests in the test suite (`security-testing.md`, `assets/laravel/AccessControlTest.php`)

## Level 3 · Spartan (money or personal data)

- [ ] MFA required for owners, admins, and anyone who moves money, changes roles, or exports personal data (`auth-sessions.md`)
- [ ] Money logic on the server: prices from the database, transactions and row locks, idempotency keys (`access-control.md`, `payments-privacy.md`)
- [ ] Payment and messaging webhooks: signature verified, replay-safe, status re-checked with the provider (`api-abuse.md`, `payments-privacy.md`)
- [ ] Append-only audit log for money and admin actions (`logging-monitoring.md`)
- [ ] Sensitive columns and all backups encrypted, encryption keys backed up (`config-deploy.md`)
- [ ] UU PDP and PP 33/2026 basics: data minimization, privacy notice, retention, processor agreements, 3 x 24 hour breach notice (`payments-privacy.md`)
- [ ] Strict nonce-based CSP; third-party scripts pinned with SRI or self-hosted (`browser-defenses.md`)
- [ ] SSRF guard on every server-side fetch of a user-supplied URL (`injection-xss-ssrf.md`)
- [ ] Rate limits and quotas on OTP, messaging, exports, AI calls, and paid APIs (`api-abuse.md`)
- [ ] CI runs secret scanning and dependency audits; an update bot with a cooldown (`dependencies.md`, `assets/ci/security.yml`)
- [ ] CDN or WAF in front, and the origin accepts web traffic only from it (`config-deploy.md`)
- [ ] Alerts on login spikes, new admin accounts, webhook verification failures, and failed backups (`logging-monitoring.md`)
- [ ] Written incident response plan (`logging-monitoring.md`, `assets/incident-response.md`)
- [ ] Aegis scan and a ZAP baseline scan before each release (`security-testing.md`)

## Level 4 · Titan (software for many customers)

- [ ] Tenant isolation enforced centrally (global scopes or RLS) and covered by cross-tenant tests (`access-control.md`)
- [ ] Per-customer or per-site credentials: backup keys, update tokens, API keys (`self-hosted-lan.md`)
- [ ] Signed releases or images, deployed by digest, with a ready rollback (`dependencies.md`)
- [ ] Threat model for each major feature (`threat-modeling.md`)
- [ ] Security checklist and Semgrep on every pull request (`security-testing.md`)
- [ ] Users can see and revoke their sessions and devices (`auth-sessions.md`, `self-hosted-lan.md`)
- [ ] Step-up authentication before refunds, exports, and role changes (`access-control.md`)
- [ ] Key rotation schedule; least-privilege cloud, CI, and registry tokens (`config-deploy.md`, `dependencies.md`)
- [ ] Hardened containers and servers: non-root, read-only where possible, no published database ports, scanned images (`config-deploy.md`, `assets/docker/docker-compose.secure.yml`)
- [ ] Central error tracking, uptime checks, and health monitoring across every install (`logging-monitoring.md`)
- [ ] `/.well-known/security.txt` and a monitored inbox for reports (`assets/security.txt`)
- [ ] SBOM generated for every release (`dependencies.md`)
- [ ] External penetration test before launch and once a year (`security-testing.md`)

## Level 5 · Olympus (maximum)

- [ ] Verified against OWASP ASVS 5.0 Level 3 (`security-testing.md`)
- [ ] Phishing-resistant MFA (FIDO2 security keys or passkeys) for every staff and admin account
- [ ] Zero-trust admin access: company SSO, managed devices, VPN or ZTNA, and no admin surface on the public internet
- [ ] Keys held in a KMS or HSM, envelope encryption, and a separate key per tenant
- [ ] Service-to-service traffic authenticated and encrypted (mTLS or equivalent)
- [ ] Immutable (WORM) backups and audit logs with retention locks
- [ ] SIEM with 24/7 monitoring and anomaly detection
- [ ] Bug bounty program and periodic red-team exercises
- [ ] Supply chain: build provenance (SLSA), reproducible builds, a private registry mirror, and review gates for new dependencies
- [ ] Disaster recovery with tested RTO and RPO targets and a second region
- [ ] Formal compliance where it applies: ISO 27001, SOC 2, PCI DSS
- [ ] Incident tabletop exercises at least twice a year

At Level 5, most items are organizational and need budget and people, not just code. Say so plainly, and help with the parts that are code and configuration.

## Add-ons (any level)

- AI features (chatbots, AI search, agents that call tools, AI-generated content): `ai-llm-security.md`
- On-site and LAN servers (POS, kiosks, office tools, PWAs on shop WiFi): `self-hosted-lan.md`

## OWASP Top 10:2025 map

When the owner asks about OWASP, or an audit report needs a standard to point to, tag each finding and scorecard row with its category from this table. A category the scan can't check (design, logging) still needs an answer: look at the code and ask the owner.

| OWASP 2025 | Where Aegis covers it | Scan rules that catch it |
|---|---|---|
| A01 Broken Access Control | `references/access-control.md`, core rules 2 and 3 | `laravel.idor`, `laravel.admin-routes-no-auth`, `next.action-no-auth`, `wp.rest-no-permission`, `wp.is-admin-auth`, `sql.no-rls`, `sql.policy-true-*`, `firebase.rules-*`, open redirects |
| A02 Security Misconfiguration | `references/config-deploy.md`, `references/browser-defenses.md` | `env.debug-prod`, `py.debug-on`, `wp.debug-on`, `php.debug-config`, CORS, CSP, headers, Docker; the probe on live sites |
| A03 Software Supply Chain Failures | `references/dependencies.md` | `--audit` (composer and npm), `deps.*-outdated` for Next.js, Django, WordPress, Rails, .NET, missing lock files |
| A04 Cryptographic Failures | `references/auth-sessions.md`, `references/config-deploy.md` | `php.weak-hash`, `py.weak-hash`, `spring.noop-password`, `*.tls-off`, secrets in code, git history, and browser bundles |
| A05 Injection | `references/injection-xss-ssrf.md` | `*.sql-interp`, `*.sql-concat`, `*.exec-*`, `node.nosql-where`, unescaped output in every stack |
| A06 Insecure Design | `references/threat-modeling.md`, the levels in this file | Few: design flaws rarely show as a pattern. Use the threat model and server-side prices and totals |
| A07 Authentication Failures | `references/auth-sessions.md`, the auth recipes | `laravel.login-throttle`, `wp.no-login-limit`, `node.jwt-verify-no-alg`, `supabase.getsession-server`, session cookie and secret rules |
| A08 Software or Data Integrity Failures | `references/payments-webhooks.md`, `references/api-abuse.md` | `pay.webhook-unverified`, `pay.stripe-skip-verify`, `*.unsafe-deserialize`, `php.unserialize*` |
| A09 Security Logging and Alerting Failures | `references/logging-monitoring.md`, `assets/incident-response.md` | None: check by reading the code and asking the owner |
| A10 Mishandling of Exceptional Conditions | Core rule 8, `references/api-abuse.md` | `node.error-stack`, `spring.error-stacktrace`, debug pages that leak stacks |

## Audit scorecard

End every full audit with this scorecard, after the findings and before the Security notes. It shows the owner, item by item, how much of the level is in place and what to do next. Because it uses the same checklist every time, rerunning it after fixes shows real progress.

Include one row for every item of the site's level and the levels below it, plus the add-ons that apply. Give each row one status:

| Status | Meaning |
|---|---|
| Done | In place, with evidence: a `file:line`, a probe result, or the owner's answer |
| Partial | Present but incomplete or easy to get around, for example a login limit that fake IPs can skip |
| Missing | Not in place |
| Can't check | Not visible in the code or from outside, such as backups, registrar MFA, or the production `.env`. Ask the owner instead of guessing |
| Not needed | Does not apply to this site, for example password reset when nobody but the owner logs in. Say why |

Format:

```
### Aegis scorecard (Level <n> <name>)
| Item | Status | Evidence or fix |
|---|---|---|
| <checklist item> | Done | <file:line, or what the probe saw> |
| <checklist item> | Partial | <what is missing> -> <fix> |
| <checklist item> | Missing | <fix> |
| <checklist item> | Can't check | <question for the owner> |
| <checklist item> | Not needed | <why> |

Score: <done> of <items that apply> done (<percent>%). <partial> partial, <missing> missing, <can't check> to confirm with the owner.
Fix first: <up to 3 Partial or Missing items, the most severe first>
```

Before scoring, ask for what turns Can't check into real answers: the live URL (for the probe) and, on Supabase, the output of `assets/supabase/security-checks.sql`. If the owner can't give them yet, score anyway and add one line under the score: "Verified so far: code only. Can't check rows need the live URL and the policy list."

Rules:
- Only mark an item Done when you saw the evidence. "Probably fine" is Can't check, not Done.
- When one checklist row bundles several checks (for example "auth, sessions, and lockout"), split it into one row per check, so a single gap doesn't hide the parts that are done.
- Items that apply are every row except Not needed. Partial and Can't check count as not done, so the score can only go up when the owner confirms or fixes them.
- Keep each row to one line, and put the long explanations in the findings above it.
- Use the scorecard for full audits only. For a single feature or a quick check, the Security notes are enough.
