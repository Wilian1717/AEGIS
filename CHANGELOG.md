# Changelog

All notable changes to Aegis. Dates are when the version was finished.

## v2.2 (2026-12-11)

Stronger tools, shaped by two real audits: a Laravel site on shared hosting and a Next.js and Supabase app.

### Scan: fewer false alarms
- Skips Blade `{!! !!}` and Alpine `x-html` output that is already escaped with `e()`, fixed strings like a sitemap's `<?xml` line, and test code.
- Reports HTML Purifier output, escaping helpers, and lookups by a validated ID as Low instead of Medium.
- Reports SECURITY DEFINER functions as Info when they are triggers, or when they fix `search_path`, check permission inside, and anon can't call them.
- On the real Laravel site, 13 false Medium findings became 0.

### Scan: new checks
- Laravel: `trustProxies('*')` that lets visitors fake their IP, `'unsafe-inline'` in a CSP, security switches turned off in `.env`, rate limits or CAPTCHA that run only when a setting is on, login limits keyed only by username and IP, no HTTPS redirect in `public/.htaccess`, admin route groups without auth middleware, GET routes that change data, Livewire ID properties without `#[Locked]`, and the standard Alpine.js build next to a CSP without `'unsafe-eval'`.
- Next.js and Supabase: secret-sounding public env variables (`NEXT_PUBLIC_`, `VITE_`, and others), rated by whether code uses them; the same variables used in browser code in old git commits; password-checking definer functions that anon can call; password rules checked only in the browser; and admin pages that count rows from the browser.
- On the real Next.js app, the scan went from 2 Low and 1 Info to 1 High, 3 Medium, and 3 Info, and now catches both problems that had been found by hand.

### Scan: CI
- `--format sarif` for GitHub code scanning. `assets/ci/security.yml` uploads it with `github/codeql-action/upload-sarif@v4`.
- `.aegisignore` for accepted risks: `rule | path glob | expires | reason`. Hidden findings don't count for `--fail-on`, expired lines stop hiding, and unused or invalid lines are reported. `--no-ignore` shows everything.
- `--audit` reports packages that ship to users apart from dev-only ones (`npm audit --omit=dev`, `composer audit --no-dev`). Dev-only findings rank one step lower.

### Probe
- Reports whether a CDN or proxy sits in front, which shows whether `trustProxies('*')` is a real problem.
- An opt-in Supabase check: with `--supabase-url`, `--anon-key`, and `--tables` or `--tables-from`, it sends one HEAD request per table (at most 15) with `Prefer: count=exact` and reports tables that logged-out visitors can read. Only row counts come back. It refuses service or secret keys and needs `--authorized` for projects that aren't local.

### Guides and templates
- Audit scorecard at the end of every full audit: each checklist item marked Done, Partial, Missing, Can't check, or Not needed, with a score. Before scoring, Aegis asks for the live URL and the Supabase policy check output.
- New notes on public env secrets, shared-password admin functions, admin counts, server-side password rules, shared hosting (cPanel, LiteSpeed), terms pages and account deletion, and fixing shipping packages first.
- New templates: Laravel backups with a restore checklist, an append-only audit log, SPF/DKIM/DMARC records, a contact-form privacy notice in English and Indonesian, and a PP 33/2026 and UU PDP checklist.

## v2.0 (2026-12-10)

Renamed to Aegis. Five defense levels, the scan and probe scripts, ten templates, and guides for AI features, threat modeling, and security testing.

## v1.0 (2026-12-10)

First version, `web-security-defense`.
