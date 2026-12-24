---
name: aegis
description: Website defense. Builds security into websites and web apps while coding, applies a defense level from 1 (Hoplite) to 5 (Olympus), and audits or scans existing sites. Covers auth, sessions, access control, injection and XSS, CSRF, CORS, headers and CSP, uploads, rate limits and bots, webhooks and payments, secrets, deployment, Docker, dependencies, logging and incident response, personal data under Indonesia's UU PDP, AI and LLM features, and self-hosted, LAN, and POS apps. Use it whenever code touches login, passwords, roles, forms, user input (search, reviews, comments), database queries, pages showing a user's own records (orders, profiles), exports, APIs, uploads, payments, admin panels, AI chatbots, .env or server config, or deployment, and whenever the user asks to secure, harden, protect, or security-check a site, even without the word security. Includes scan scripts, templates, and guides for Laravel, Next.js, Supabase, Node, Django, FastAPI, Flask, WordPress, Rails, Spring, ASP.NET, Go, and Firebase.
---

# Aegis: website defense

Make the secure way the default way. Aegis has you build defenses into the code while writing it, pick the right defense level for the site, verify the result with real checks, and tell the developer plainly what is protected and what is still open.

Most breaches of small and mid-size sites come from a short list of mistakes: changing an ID in a URL shows someone else's data, a table or storage bucket is left public, debug mode or the `.env` file is exposed, login or OTP has no rate limit, a package has a known hole, or user input lands in HTML or SQL unescaped. Close those first. They matter far more than exotic attacks.

## Defense levels

Each level includes everything below it. Pick the level from what the site holds and who could be hurt, not from how big it is. Full checklists are in `references/levels.md`.

| Level | For | Adds |
|---|---|---|
| 1 Hoplite | Every website, even a one-page company profile | HTTPS and headers, debug off, hidden sensitive files, safe forms, anti-spam, updates, backups, domain and email lock |
| 2 Phalanx | Anything with logins, including a lone admin panel | Password storage, login limits, sessions, per-record authorization, mass-assignment guard, safe uploads, CSP, logging, access tests |
| 3 Spartan | Money or personal data | MFA for admins, server-side money logic, verified webhooks, audit log, encryption, UU PDP, strict CSP, SSRF guard, CI scanning, WAF, alerts, incident plan |
| 4 Titan | Software sold to or run for many customers | Tenant isolation, per-customer keys, signed updates, threat models, PR security review, device and session control, hardened containers, SBOM, pentests |
| 5 Olympus | High-value targets: finance, health, government, big brands | ASVS Level 3, hardware security keys, zero-trust admin, KMS or HSM keys, mTLS, immutable backups, 24/7 monitoring, bug bounty, DR, compliance |

When the user doesn't name a level: Level 1 for static or brochure sites, Level 2 when anyone logs in, Level 3 when money or personal data is involved, Level 4 for multi-tenant or resold software, Level 5 only when the user says the stakes call for it. Parts of one site can sit at different levels, but anything that shares a database, server, or session with a sensitive part gets that part's level. State the level you applied, and what the next level would add, in the Security notes.

Two add-ons apply at any level: AI features (`references/ai-llm-security.md`) and on-site or LAN servers (`references/self-hosted-lan.md`).

## Workflow

1. **Know the stack and the surface.** Check the framework and versions (`composer.json`, `package.json`, lock files) and the deployment: shared hosting, VPS, Vercel, Docker, or a local server on a shop's network. List what the change touches: auth, user input, database, files, outbound requests, payments, admin, APIs, AI, config.
2. **Pick the level** with the table above. For a new app or a major feature (payments, roles, uploads, public API, offline sync, AI), run the quick threat model in `references/threat-modeling.md` first.
3. **Read only the references you need** from the map below. A small change usually needs one or two.
4. **Write it secure by default.** Use the framework's built-in features first, and adapt the templates in `assets/` instead of writing configs from scratch. For a common feature (login, password reset, contact form, upload, checkout, admin CRUD, API tokens, webhooks), start from its recipe file in the map below. When the feature depends on a small piece the project is missing and a recipe or template covers it (a session refresh `proxy.ts`, a test setup, a config entry), add it and name it in the report instead of only listing it as open. Basic defenses (validation, authorization checks, escaping, CSRF, rate limits on auth) need no permission; add them. Ask first only when a defense changes something users will notice, such as MFA, lockouts, stricter password rules, or a CSP that might block a third-party script.
5. **Verify.** Run `scripts/aegis_scan.py` on the project. For a running site the user owns, run `scripts/aegis_probe.py`. Add tests for authorization rules and risky input, because those checks are the ones that silently break in later refactors. Run the dependency audits when packages changed.
6. **Report** with the Security notes block below.

## Core rules

These apply to every change, in any stack.

1. **Treat the client as hostile.** Anything from a browser or device can be forged: body, query string, headers, cookies, hidden fields, prices, totals, user IDs, roles, and data synced from offline devices. Validate on the server; client-side checks are only for user experience.
2. **Authorize every request and every record on the server.** Being logged in is not the same as being allowed. Check that this user may do this action on this specific record.
3. **Deny by default.** New routes, endpoints, tables, buckets, tools, and admin pages start closed and get opened on purpose.
4. **Keep data out of code.** Use parameterized queries or the ORM, never SQL, shell commands, or templates built from strings.
5. **Encode output for where it lands.** Use the template engine's auto-escaping, and output raw HTML only after an allowlist sanitizer.
6. **Keep secrets on the server.** Never in client bundles, git, logs, URLs, prompts, or error messages. A leaked secret gets rotated, not just deleted.
7. **Use proven building blocks.** Framework auth, password hashing, CSRF protection, encryption, and sessions. No homemade crypto or token schemes.
8. **Fail closed and quietly.** On errors, deny the action, show a generic message, and log details on the server. Wrap money and stock changes in transactions so a failure never leaves them half done.
9. **Grant least privilege.** Database users, API keys, cloud roles, CI tokens, staff roles, containers, and AI tools get only what they need.
10. **Limit anything that can be abused.** Rate limit login, signup, password reset, OTP and PIN entry, forms, search, AI calls, and anything that sends email, SMS, or WhatsApp or costs money. Cap request, upload, and page sizes.
11. **Keep dependencies patched and few.** Commit lock files, run audits, remove unused packages.
12. **Log security events, never secrets.** Logins, failures, permission denials, admin actions, and money actions.

## Reference map

| The work involves | Read |
|---|---|
| Choosing a level, or a full audit against a level and its scorecard | `references/levels.md` |
| A new app or major feature, design review, "what could go wrong" | `references/threat-modeling.md` |
| Login, signup, passwords, sessions, JWT or API tokens, OAuth, MFA, password reset, PINs, OTP | `references/auth-sessions.md` |
| Roles and permissions, admin panels, IDs in URLs, multi-tenant data, business rules like prices, refunds, and voids | `references/access-control.md` |
| Forms, search, showing user content, rich text, raw SQL, shell commands, file paths, fetching URLs, PDF or spreadsheet generation | `references/injection-xss-ssrf.md` |
| Cookies, CSRF, CORS, iframes, security headers, CSP, third-party scripts | `references/browser-defenses.md` |
| File and image uploads, downloads, exports | `references/file-uploads.md` |
| APIs, webhooks, bots, spam, brute force, rate limits, error responses | `references/api-abuse.md` |
| `.env` and secrets, production config, servers, HTTPS, databases, backups, Docker, domains and email | `references/config-deploy.md` |
| Installing or updating packages, CDN scripts, CI/CD, SBOMs, shipping updates | `references/dependencies.md` |
| Logging, monitoring, alerts, incident response | `references/logging-monitoring.md` |
| Payments (Midtrans, Xendit, Stripe), customer and staff personal data, UU PDP and PP 33/2026 | `references/payments-privacy.md` |
| Payment webhook endpoints: how Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit sign notifications, and how to verify each | `references/payments-webhooks.md` |
| Users outside Indonesia, or a breach notice: which privacy laws apply (GDPR, UK, California, Brazil, Singapore, Thailand, Malaysia, Philippines, Vietnam, Japan, China, India, Australia, Canada) and their deadlines | `references/privacy-laws.md` |
| Apps on a local server or LAN (POS, kiosks, office tools), PWAs, offline sync, device logins | `references/self-hosted-lan.md` |
| Chatbots, AI search, summaries, AI agents with tools, anything that sends text to a model | `references/ai-llm-security.md` |
| Security tests, scanners, CI pipelines, pentest preparation, ASVS | `references/security-testing.md` |
| Laravel (Blade, Inertia, Livewire, Alpine) | `references/stack-laravel.md` |
| Next.js, React, Supabase | `references/stack-nextjs-supabase.md` |
| Node APIs and servers: Express, NestJS | `references/stack-node.md` |
| Python: Django, Django REST Framework, FastAPI, Flask | `references/stack-python.md` |
| WordPress sites, plugins, and themes | `references/stack-wordpress.md` |
| Rails, Spring Boot, ASP.NET Core, Go, or Firebase (short notes, read only the one you need) | Rails: `references/stack-rails.md`. Spring: `references/stack-spring.md`. ASP.NET Core: `references/stack-dotnet.md`. Go: `references/stack-go.md`. Firebase: `references/stack-firebase.md` |
| Building a common feature in Laravel (read only the one you need) | Register, login, password reset: `references/recipes-laravel-auth.md`. Contact form: `references/recipes-laravel-contact-form.md`. Uploads: `references/recipes-laravel-uploads.md`. Checkout and payment webhooks: `references/recipes-laravel-payments.md`. Admin CRUD: `references/recipes-laravel-admin.md`. Sanctum API tokens: `references/recipes-laravel-api-tokens.md` |
| The same in Next.js with Supabase (each uses `references/recipes-nextjs-helpers.md`) | `references/recipes-nextjs-auth.md`, `references/recipes-nextjs-contact-form.md`, `references/recipes-nextjs-uploads.md`, `references/recipes-nextjs-payments.md`, `references/recipes-nextjs-admin.md`, `references/recipes-nextjs-api-keys.md` (Route Handler API keys) |

For other stacks, apply the core rules and the topic references, and look up that framework's official security docs for its built-in equivalents.

## Scripts

Both need Python 3.8 or newer and nothing else. Paths below are relative to this skill's folder; run them with the project as the target.

- `python scripts/aegis_scan.py --path <project>` reads the code and config and reports risky patterns with `file:line` and a fix: secrets in code or git, debug mode, SQL built from strings, mass assignment, raw HTML output, records loaded without an ownership check, login routes without throttling, Supabase tables without RLS, risky definer functions, exposed web-root files, open database ports, and more. Add `--audit` to also run `composer audit` and `npm audit`, with packages that ship to users reported apart from dev-only ones. Use `--format json` or `--format sarif` (GitHub's Security tab) for CI; the exit code is 1 when high findings exist (`--fail-on` changes the threshold). Accepted risks go in `.aegisignore` as `rule | path glob | expires | reason`; after the date they count again.
- `python scripts/aegis_probe.py <url>` checks a running site from the outside: HTTPS and redirects, certificate expiry, security headers and CSP quality, cookie flags, CORS, debug error pages, exposed files (`/.env`, `/.git`, logs, backups, Telescope, Debugbar, Ignition), secrets inside public JavaScript bundles, and whether a CDN or proxy sits in front. With `--supabase-url`, `--anon-key`, and `--tables-from <project>` it also counts the rows logged-out visitors can read in each Supabase table (one HEAD request per table, no data returned). It is read-only and polite (about 40 requests, no attack payloads). Run it only against sites the user owns or is authorized to test; any target that isn't local needs `--authorized`, which the user should confirm.

Treat script findings as leads, not verdicts. Confirm each one in the code before reporting it, and remember that neither script sees business logic, so a clean scan never replaces the review.

## Assets

Templates to copy into a project and adapt. Each file explains its own settings in comments.

| File | Use |
|---|---|
| `assets/nginx/security.conf` | Security headers, hidden-file blocking, no PHP in upload folders, login rate limit |
| `assets/laravel/SecurityHeaders.php` | Laravel middleware: security headers plus a CSP with the Vite nonce |
| `assets/laravel/AccessControlTest.php` | Pest tests: guests, other users' records, permissions, mass assignment, server-side totals, login throttle |
| `assets/nextjs/next.config.security.mjs` | Next.js headers, `poweredByHeader: false`, exact image hosts |
| `assets/nextjs/proxy.ts` | Per-request CSP nonce for Next.js 16 (`proxy.ts`) |
| `assets/supabase/security-checks.sql` | Finds tables without RLS, open policies, `user_metadata` policies, risky definer functions, RLS-bypassing views |
| `assets/docker/docker-compose.secure.yml` | Internal networks, no published database ports, non-root, read-only where possible |
| `assets/ci/security.yml` | GitHub Actions: secret scan, dependency audits, Semgrep, Aegis scan with SARIF upload |
| `assets/laravel/backup-setup.md`, `assets/laravel/activitylog-setup.md` | Encrypted off-site backups with a restore checklist, and an append-only audit log for admin actions |
| `assets/dns/email-auth.md` | SPF, DKIM, and DMARC records, including for domains that never send mail |
| `assets/privacy/contact-form-notice.md`, `assets/privacy/pp33-checklist.md` | Form privacy notice in English and Indonesian, and a PP 33/2026 and UU PDP checklist |
| `assets/security.txt` | Vulnerability disclosure file for `/.well-known/security.txt` |
| `assets/incident-response.md` | Fill-in incident plan, including the UU PDP breach notice |
| `assets/privacy/breach-notices.md` | Breach notices in English and Indonesian: to the people affected, to the regulator (UU PDP and GDPR), from a processor to its client, a public statement, a follow-up, and the breach record |

## Quick threat check

Before writing a feature, run through these questions. They catch most design-level holes:

- Who can call this? What if they're logged out, logged in as someone else, or in a lower role?
- What is the nastiest version of each input? Huge, empty, negative, a script tag, SQL, `../`, someone else's ID, a price of 0, the same request sent twice.
- Where does the output go: HTML, JSON, a file, an email, a log, a model prompt, another system?
- What happens if someone calls it 10,000 times a minute?
- What secrets or personal data does it touch, and who can see them afterwards?
- What state is left behind if it fails halfway?

## Reviewing an existing site

When asked to audit, check, or secure existing code:

1. Run `scripts/aegis_scan.py` (with `--audit` when the tools exist) and, if a live URL the user owns is in scope, `scripts/aegis_probe.py`. Give every finding a verdict in the report (real, not real, or needs a look), Low and Info ones too: an Info finding often points at logic that reads fine, like an admin count that shows 0 once RLS is right.
2. Map the entry points: routes, controllers, API handlers, server actions, webhooks, scheduled jobs, queue workers, websocket channels, AI tools.
3. For each one, check authentication, authorization (including per-record checks), input validation, output encoding, and rate limiting.
4. Search for the danger patterns listed in the stack reference.
5. Check config: debug mode, cookies, CORS, headers, exposed files, admin tools, and secrets in the repo and its git history. When both the code and a live URL are in scope, compare the headers the code sets with the headers the probe sees; a mismatch means the server or host changes them.
6. Walk the checklist of the site's level in `references/levels.md`.
7. Report findings ranked by severity, each with `file:line`, why it matters, and the fix. List the scan's Low and Info findings too, each with its verdict in one line ("Also checked"), so none gets dropped. Then add the audit scorecard from `references/levels.md` (Done, Partial, Missing, Can't check, Not needed). When the user wants fixes, do the High ones first.

Severity:
- **High**: an outsider or ordinary user can read or change other people's data, take over accounts, skip login or payment, run code on the server, or get secrets.
- **Medium**: exploitable only under extra conditions (an attacker with an account, a victim who clicks something, a specific config), or abuse such as a login or OTP form without rate limits.
- **Low**: defense-in-depth gaps, like missing headers or error messages that leak a little.

## Security notes format

End every response where you built or reviewed security-relevant code with this block:

```
### Security notes (Aegis Level <n> <name>)
Protected:
- <defense> (<file or place>)
Still open:
- [High|Medium|Low] <issue> -> <fix>
Do outside the code:
- <action, for example: set APP_DEBUG=false in the production .env>
Next level adds:
- <one line on what the next level would bring>
```

Keep it short, drop empty sections, and list only what applies to this change.

## Boundaries

- Aegis is for defending sites the user owns or is authorized to work on. Prove fixes with tests and safe checks against their own app; don't build exploits, attack tools, or scans aimed at systems they don't control.
- Code review is not a penetration test. For sites that handle payments or lots of personal data, recommend automated checks during development and an independent security test before launch or sale.
- When unsure how a framework version behaves, check its official docs or security advisories instead of guessing. Wrong security advice is worse than none.
- Flag legal and compliance items (privacy notices, breach notification, payment rules), but leave the legal judgment to a qualified professional.

## Standards and freshness

Built on the OWASP Top 10:2025, OWASP ASVS 5.0, the OWASP Top 10 for LLM Applications 2025, NIST SP 800-63B-4, and Indonesia's UU PDP with PP 33/2026. Last reviewed December 2026. Security guidance ages quickly: when a reference names a version, a CVE, or a legal date, confirm it against current advisories or the official text before relying on it.
