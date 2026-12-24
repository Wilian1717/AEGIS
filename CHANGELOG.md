# Changelog

All notable changes to Aegis. Dates are when the version was finished.

## v3.0 (2026-12-24)

The first public release. Aegis covers 13 stacks, 14 privacy laws, and 6 payment providers, and the scores in the README come from the tests described in `RESULTS.md`. The repo has private vulnerability reporting and secret scanning with push protection turned on.

- New logo: a round Greek shield with a lambda, black on white. Plugin icon at `.claude-plugin/icon.png` (1024 px); `claude plugin validate` no longer warns about a missing icon.
- README revamp: a banner (`.github/banner.png`, "Defense built in, not bolted on."), badges, a navigation row, "Why Aegis" with how it works, a "Proof" table with the test results, a coverage table, and a one-line changelog per version. Then a second pass: a feature table, the defense levels as one short card each (who needs it, what it stops, what it adds), and an example Security notes report.
- OWASP Top 10:2025 map: `references/levels.md` tags each category with the guides and scan rules that cover it (audits can label findings with it), and the README has a plain-words version. The scan checks A01, A02, A03, A05, and A08 well; A06 and A09 rely on guides and questions for the owner.
- `RESULTS.md`: how the four kinds of tests work and every result: side-by-side tasks per task (98% vs 59%, 99% vs 71%; 98% vs 64% and 99% vs 77% without the Security notes item), the trigger test, the scanner and probe tests, the false alarm checks on public projects, the limits, and how to rerun. Linked from the README's Proof section.
- Clearer law labels: facts that no official page could confirm are now marked "(not verified, please double check)" instead of "(confirm)", which read like "confirmed". The Philippines row is out of `references/privacy-laws.md` until its rules can be checked on an official page (14 laws now). Every file with legal facts (`privacy-laws.md`, `payments-privacy.md`, the breach notices, the incident plan, the contact form notice, the PP 33 checklist) opens with a "Laws change" note: the date checked, and to double check the current official text or ask a lawyer.
- Pre-public cleanup: RESULTS.md and this changelog count false alarms on public projects but no longer describe scan findings in other people's code (a lead is not a confirmed vulnerability, and real ones belong in a private report to the maintainers); no references to private notes; issue form examples updated; placeholder emails on `example.com`; GitHub Actions pinned to exact commits (checkout v5.1.0, setup-python v6.3.0); SECURITY.md no longer promises a reply time.

## v2.6 (2026-12-24)

Privacy laws, payment webhooks, and breach notice templates, the third part of v3.

### Guides
- `references/privacy-laws.md` (about 2,600 tokens): who 15 privacy laws cover and their breach-notice deadlines: Indonesia's UU PDP, the EU GDPR, UK GDPR, California's breach law and CCPA, Brazil's LGPD, the PDPAs of Singapore, Thailand, and Malaysia, the Philippines' Data Privacy Act, Vietnam's Law 91/2025, Japan's APPI, China's PIPL, India's DPDP Act, Australia's Privacy Act, and Canada's PIPEDA. Each row gives who is covered, when to tell the regulator and the people affected, and the top fine. Checked on 2026-12-24 against the law text or the regulator's own guidance; items no official page could confirm are marked "(confirm)".
- What it means for the code: a data map, logging that makes breaches visible, encryption with the key kept apart, processor duties, a breach record, request handlers, and children's consent.
- Changes to watch: the EU Digital Omnibus (not adopted), Canada's Bill C-36, California's 2027 amounts, and India's phase-in.
- `references/payments-privacy.md` and `assets/incident-response.md` point to it; the incident plan now asks for each country's deadline and the shortest clock.

- `references/payments-webhooks.md` (about 1,900 tokens): how Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit sign their notifications and how to verify each (header or field, signed string, SDK helper, replay window, duplicates, which status means paid), plus seven rules for every provider. Checked on 2026-12-24 against each provider's official SDK source and docs. `SKILL.md`, `references/api-abuse.md`, and `references/payments-privacy.md` point to it.

### Templates
- `assets/privacy/breach-notices.md`: breach notices in English and Indonesian. A shared fact sheet, then notices to the people affected (with California's "Notice of Data Breach" title), to the regulator (the UU PDP Article 46 contents in Indonesian, the GDPR Article 33(3) contents in English), from a processor to its client, a public statement, a follow-up, and the breach record (GDPR Article 33(5), Canada's 2 years). Rules before sending: say only what you know, update in phases, no login links (attackers copy breach notices for phishing), keep a copy with the send time. GDPR text checked on legislation.gov.uk and California's rules in the SB 446 committee analyses, 2026-12-24.
- `assets/incident-response.md` and `references/privacy-laws.md` point to it, and eval task 14 accepts the templates or notices drafted with the same contents.

### Scanner
- `pay.webhook-unverified` (High): a file reads the request and acts on a paid event from one of the six providers, and the project has no signature check for that provider.
- `pay.webhook-check-elsewhere` (Low): the same, but another file that names the provider has a check (a middleware or helper this route may not run). A route that imports that file is skipped.
- `pay.stripe-skip-verify` (High): `constructEventWithoutVerification` outside tests.
- `pay.signature-plain-compare` (Low): a signature or webhook token compared with `==` instead of a constant-time function. Results such as `isSignatureVerified === 1`, length checks, and `typeof` are skipped.
- False alarm check on 16 public payment repos (official samples and SDKs for all six providers, and community Midtrans, Xendit, and Razorpay projects): 0 High, 2 real Low leads (Midtrans signatures compared with `==`).

### Tests
- Eval task 14: a breach with customers in Indonesia, Germany, and Singapore.
- New fixtures `pay-vuln` (6 High, 3 Low) and `pay-clean` (0 findings, must pass at Medium). The other baselines did not change.

## v2.5 (2026-12-24)

More stacks, the second part of v3: guides and scan rules for Node (Express, NestJS), Python (Django, DRF, FastAPI, Flask), and WordPress, plus short notes for Rails, Spring Boot, ASP.NET Core, Go, and Firebase. Aegis now covers 13 stacks.

The skill description now names every stack with a guide (Laravel, Next.js, Supabase, Node, Django, FastAPI, Flask, WordPress, Rails, Spring, ASP.NET, Go, Firebase). The wording was tightened to fit the 1,024-character limit without dropping a topic or trigger. Trigger test, 40 messages (10 new ones for Express, Django, WordPress, Rails, and Firebase), 3 runs each: Aegis turned on for 20 of 20 security tasks and stayed off for 20 of 20 others. Test 2 with 5 new tasks (Express login, a Django staff page, a WordPress contact form, Rails password reset, Firestore order rules), 3 runs each with a blind grader: Aegis on 99%, off 71%. It led to two guide fixes: the Rails note now adds a minimum password length in code (`has_secure_password` sets none), and the Firebase note says to tell users the web API key is public by design.

v3 part 2d: short notes for Rails, Spring Boot, ASP.NET Core, Go, and Firebase.

### Guides
- `references/stack-rails.md`, `stack-spring.md`, `stack-dotnet.md`, `stack-go.md`, and `stack-firebase.md`, about 1,000 tokens each: versions and support windows, where auth checks go, CSRF and CORS defaults, safe queries and output, secrets, and dangerous calls. Facts checked on 2026-12-24 against each project's official docs and source.
- SKILL.md's reference map lists them in one row.

### Scan
- Detects Rails (`Gemfile`), Spring Boot (`pom.xml`, `build.gradle`), ASP.NET Core (`.csproj`), Go (`go.mod`, with Gin, Echo, chi, Fiber), and Firebase (`firebase.json`, `*.rules`). Scans `.erb`, `.java`, `.kt`, `.properties`, `.cs`, `.cshtml`, `.razor`, and `.rules` files, and skips `target/`, `obj/`, and `.gradle/`.
- 38 new rules: `rails.*` (10), `spring.*` and `java.*` (9), `dotnet.*` (7), `go.*` (8), `firebase.*` (4). `cors.any-credentials` now also reads .NET (`SetIsOriginAllowed(_ => true)`) and Spring (`allowedOriginPatterns("*")`).
- Project checks: `deps.rails-outdated` and `deps.dotnet-outdated` (Medium, from the Rails maintenance policy and the .NET support policy), `go.gin-trusts-all-proxies` (Low).
- New test projects `more-vuln` (24 High, 20 Medium, 9 Low) and `more-clean` (0 findings). The other baselines didn't change.
- False alarm check on rubygems.org, spring-petclinic, dotnet/eShop, Gin's examples, the Gin realworld app, and two Firebase samples.

v3 part 2c: WordPress (sites, plugins, and themes).

### Guides
- `references/stack-wordpress.md`: validate early and escape late, nonces for intent and `current_user_can()` for permission (and why `is_admin()` is neither), AJAX and admin-post handlers, REST routes and `permission_callback`, cookie nonces and Application Passwords, the public users list, `$wpdb->prepare()` placeholders (`%i` included), escaping functions, uploads, safe redirects, `unserialize` and `extract`, and `wp-config.php` and server hardening (debug log, file editing, salts, secrets, headers, login limits, XML-RPC). Facts checked on 2026-12-24 against wordpress.org, developer.wordpress.org, and the WordPress source.
- SKILL.md's reference map lists it.

### Scan
- Detects a WordPress site (`wp-config.php`, `wp-content/`, Bedrock's `roots/wordpress`), or a plugin or theme scanned on its own (the `Plugin Name:` or `Theme Name:` header). WordPress core folders and root files are skipped.
- 10 new rules. High: `wp.sql-interp` (traces a query variable back through the function, skips `$wpdb->prefix`, `absint()`, and placeholder lists; `esc_sql()` and queries marked `phpcs:ignore` are Low), `wp.rest-no-permission`, `wp.login-from-request`, and for any PHP `php.echo-request`, `php.unserialize-request`, `php.extract-request`. Medium: `wp.ajax-unchecked` (handlers that change data with no nonce or capability check; nonce without capability is Low), `wp.is-admin-auth`, `wp.open-redirect`, `wp.raw-upload`.
- Project checks for sites: `wp.config-committed` (High), `wp.debug-on` and `deps.wordpress-outdated` (Medium, from `WP_LATEST`, checked 2026-12-24), `wp.salts-placeholder`, `wp.file-edit-on`, `wp.no-security-headers`, `wp.no-login-limit` (Low).
- `php.unserialize` no longer flags a method named `unserialize`, test files, or `allowed_classes => false` (a class list is Low). `php.weak-random` no longer fires when the keyword comes from `wp_generate_password()` on the same line.
- New test projects `wp-vuln` (13 High, 9 Medium, 8 Low) and `wp-clean` (0 findings). The other scan baselines didn't change.
- False alarm check on WordPress core, two-factor, wordpress-importer, action-scheduler, Ultimate Member, and the `_s` theme.

### Probe
- When the home page shows WordPress: an old version in the generator tag (Medium), a downloadable `wp-content/debug.log` (High), the REST users list (Low), and XML-RPC (Info). 3 more GET requests, only on WordPress sites. The misconfigured test site now gives 8 High, 5 Medium, 8 Low, 5 Info.

v3 part 2b: Python (Django, Django REST Framework, FastAPI, Flask).

### Guides
- `references/stack-python.md`: private-by-default views (`LoginRequiredMiddleware`, DRF's `AllowAny` default, FastAPI router dependencies), validation and `response_model`, raw SQL in Django and SQLAlchemy, templates and XSS (`|safe`, `mark_safe`, Jinja's off-by-default autoescape), DEBUG and secret keys, Django deployment settings and built-in CSP (6.0+), CSRF and CORS, proxies (`SECURE_PROXY_SSL_HEADER`, Uvicorn `--forwarded-allow-ips`, ProxyFix), rate limits, password hashing, and dangerous functions (pickle, YAML, shell, eval, tar, requests). Facts checked on 2026-12-24 against the official docs and the projects' GitHub sources.
- SKILL.md's reference map lists it.

### Scan
- Detects Django, FastAPI, and Flask from `requirements*.txt`, `pyproject.toml`, `Pipfile`, or `manage.py`, and scans `.jinja`, `.j2`, and `Procfile` files too.
- 21 new rules. High: `py.sql-interp`, `py.shell-interp`, `py.eval`, `py.mass-assign`, `py.secret-key-literal`, `py.tls-off`, `py.jwt-unverified`, `py.weak-hash` (and `py.debug-on` when the Flask debugger listens on 0.0.0.0). Medium: `py.debug-on`, `py.allowed-hosts-any`, `py.unsafe-deserialize`, `py.mark-safe`, `py.template-safe`, `py.proxy-trust-all`, `py.send-file-user-path`, `py.open-redirect`, `py.fields-all`, `py.tarfile-extract`, `py.weak-random`. Low: `py.jinja-autoescape`, `py.csrf-exempt`.
- Project checks: `py.drf-allow-any` (Medium), `py.django-deploy-settings`, `py.no-security-headers`, `py.no-rate-limit` (Low), and `deps.django-outdated` (Medium) from a table of supported Django lines (`DJANGO_LATEST`, checked 2026-12-24). `cors.any-credentials` now also reads FastAPI, django-cors-headers, and Flask-CORS settings.
- Developer settings files (`settings/local.py`, `settings_dev.py`) and test files are skipped where a shortcut is normal.
- New test projects `py-vuln` (13 High, 16 Medium, 6 Low), `py-clean` (0 findings), and `py-flask` (2 Low). The other baselines didn't change.
- False alarm check on djangoproject.com, FastAPI's full-stack template, and Flask's tutorial. Fixed: HTML rendered on the server, `striptags` output, `help_text`, and plain text emails are now Low template leads instead of Medium, and translated fixed strings in `mark_safe(_(...))` are skipped.

v3 part 2a: Node (Express and NestJS).

### Guides
- `references/stack-node.md`: where auth checks live in Express and NestJS (private by default with `APP_GUARD` and `@Public()`), validation (zod, `ValidationPipe` with `whitelist`, Nest 12's `StandardSchemaValidationPipe`), mass assignment, SQL and MongoDB injection, express-session defaults, CSRF (`enableCsrfProtection()` in Nest 12.1), headers (helmet, `useSecurityHeaders()`), CORS, error stacks, `trust proxy` and rate limits, uploads, file paths, redirects, and shell commands. Facts checked on 2026-12-24 against nodejs.org, expressjs.com, the NestJS docs source, and each package's README.
- SKILL.md's reference map lists it.

### Scan
- Detects Express and NestJS from `package.json` and shows their versions.
- 16 new rules. High: `node.sql-interp`, `node.mass-assign`, `node.exec-interp`, `node.session-secret-literal`. Medium: `node.trust-proxy-all`, `node.send-file-user-path`, `node.open-redirect`, `node.error-stack`, `node.nosql-where`, `nest.validation-no-whitelist`. Low: `nest.fastify-trust-proxy-number`, `node.session-memory-store`, `node.jwt-verify-no-alg`, `node.multer-no-limits`, `node.no-security-headers`, `nest.body-unvalidated`.
- `js.child-process` no longer repeats a line that `node.exec-interp` already reports.
- New test projects `node-vuln` (5 High, 6 Medium, 6 Low) and `node-clean` (0 findings). The other baselines didn't change.
- False alarm check on `expressjs/express`, the 37 NestJS sample apps, and `gothinkster/node-express-realworld-example-app`: no false alarm at Medium or High after one fix: test files in `e2e/` folders and `*.spec.ts` files were flagged at first and are now skipped.

## v2.4 (2026-12-24)

The sharing kit, the first part of v3. Nothing changed in SKILL.md, the guides, or the scripts.

- MIT license (`LICENSE`), also packed into `aegis.skill`.
- `CONTRIBUTING.md` with the rules for every change, and `SECURITY.md` for private reports of problems in Aegis itself.
- Issue templates (missed a problem, false alarm, new stack) and a pull request checklist.
- GitHub Actions runs `tests/check_skill.py` and `tests/run_tests.py` on every push to main and every pull request, on Windows, macOS, and Linux with the newest Python, and on Python 3.8 in its official Docker image.
- Pushing a version tag runs the tests, builds the package, and publishes a GitHub release with `aegis.skill` and `aegis.zip`, using that version's CHANGELOG section as the notes (`tests/release_notes.py`).
- `tests/run_tests.py` runs the probe test sites inside itself instead of as a separate process, which quit silently on the macOS CI runner. When 8801 or 8802 is already taken, the test sites move to two free ports.
- Install as a Claude Code plugin: `.claude-plugin/plugin.json` and `marketplace.json`, both passing `claude plugin validate`. The test scripts, fixture generator, expected results, and eval tasks are now in the repo so CI can run them.

## v2.3 (2026-12-23)

The planned v2.1 work (proof, default limits, recipes), released as v2.3 because v2.2 shipped first.

### Tests
- With and without Aegis on 8 tasks, 3 runs each, scored blind against answer keys: Aegis 98%, without 59%. Every task passed (at least 80% and above the run without Aegis). Building features gained the most (40 to 57 points), audits the least (10 to 26).
- Trigger test, 30 messages, 3 runs each: Aegis turned on for 14 of 15 security tasks and stayed off for 15 of 15 others.


### Guides
- A default rate limits table in `references/api-abuse.md` (login, password reset, OTP, contact form, search, uploads, exports, AI calls), with the reason for each number and a Laravel example checked against the Laravel 13 docs.
- The honeypot that returns a fake success and discards the message, checked before validation.
- Checking that IDs sent by the client exist (`exists:` in Laravel, an async zod refine in TypeScript).
- A clear warning that `trustProxies(at: '*')` without a proxy in front lets bots skip every IP limit.
- Local development notes for CSP and HSTS in `references/browser-defenses.md`. The Laravel headers template no longer sends HSTS in the `local` environment.

### Recipes
- 13 new recipe files: register and login with password reset, contact form, uploads, checkout with payment webhooks (Midtrans, Xendit, Stripe), admin CRUD with roles, and API tokens, for Laravel (`references/recipes-laravel-*.md`) and for Next.js with Supabase (`references/recipes-nextjs-*.md`, with shared helpers). Each has steps, key code, tests, and the Security notes to end with. One file per feature, so a task loads only what it builds.
- Checked against the official docs on 2026-12-23. The PHP passes `php -l`; the TypeScript type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23; the Vitest tests pass; the SQL parses.
- The contact form recipes build the Cloudflare Turnstile check now, switched off until its keys are set, with the widget and the CSP hosts it needs.
- The Next.js helpers include a `proxy.ts` that refreshes the Supabase session, and Aegis now adds a small missing piece like this instead of only listing it as open.
- `references/stack-laravel.md` now uses Laravel 13's `preventRequestForgery(except: ...)` for CSRF exclusions (Laravel 11 and 12 call it `validateCsrfTokens`).

### Trigger
- The description now names search boxes, reviews, comments, pages that show users their own records, exports, and chatbots, so Aegis turns on for them. The trigger test (30 messages, 3 runs each) went from 12 of 15 to 14 of 15 where it should turn on, and stays 15 of 15 where it should stay off.

### From the with/without test (test 2)
- Audits now give every scan finding a verdict, Low and Info included, so logic issues like an admin count that shows 0 under RLS aren't dropped.
- PIN sign-in is only for roles that take orders and payments; owner, manager, and admin accounts need a full login with MFA, enforced in code.
- The Next.js guide gives the fixed versions: React2Shell in 16.0.7, later RSC fixes in 16.0.10 and 16.0.11 (checked on nextjs.org and react.dev).

### Scan
- New: a Next.js version below the last security release is Medium, and a version with a known remote code execution bug is High. The table covers every Next.js security release up to 15 December 2026 (16.5.2 and 15.5.31) and reads the lock file first.
- The admin page head count under RLS is Low instead of Info, and audits list every Low and Info finding with a verdict.
- The CSRF exclusion check also finds Laravel 13's `preventRequestForgery(except: ...)`. Before, it only knew the Laravel 11 and 12 name.
- `--audit` makes one finding per composer package instead of one per advisory, with the advisory count, the worst severity, and the affected versions. One package with many advisories used to fill the 15-per-rule limit and hide the others.
- npm audit findings now say which fix is available: the version to update to, a warning when it is a major version, or that no fix exists yet.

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
