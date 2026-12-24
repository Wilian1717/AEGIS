<p align="center"><img src=".claude-plugin/icon.png" alt="Aegis icon: a bronze shield with a Greek lambda" width="128"></p>

# Aegis: website defense skill for Claude

Aegis is a Claude skill that makes Claude build websites with security already built in, check the result with real scans, and tell you plainly what is protected and what is still open.

Without Aegis, Claude writes code that works but can forget security steps. With Aegis, Claude follows the same security checklist every time.

> **Status:** v2.6 (December 2026), covering 13 stacks, 15 privacy laws, and 6 payment providers. The scan and probe are tested on sample projects with planted bugs and checked on real projects for false alarms. In side-by-side tests (3 runs each, blind grading), Claude scored 98% with Aegis and 59% without it on 8 Laravel and Next.js tasks, and 99% vs 71% on 5 tasks for the newer stacks (Express, Django, WordPress, Rails, Firebase). Aegis turned on for 20 of 20 security tasks and stayed off for 20 of 20 others.

## What it does

- **Builds features secure by default.** Ask for a login, an upload, a payment, or an admin page, and validation, permission checks, rate limits, and safe settings go in without being asked.
- **Picks a defense level** from 1 (every website) to 5 (banks and hospitals), based on what the site holds, and says which level it applied.
- **Audits a project.** A static scan finds risky code and config and reports each problem with the file, the line, and the fix. Every full audit ends with a scorecard of the level's checklist: done, partial, missing, can't check, or not needed.
- **Fits into CI.** SARIF output puts findings in GitHub's Security tab, and an `.aegisignore` file records accepted risks with a reason and an expiry date.
- **Checks a live site you own** from the outside: HTTPS, headers, cookies, exposed `.env` or `.git` files, debug pages, secrets in public JavaScript, whether a CDN sits in front, and, for Supabase, how many rows logged-out visitors can read.
- **Ships ready-made templates:** Nginx config, Laravel middleware, Next.js CSP, Docker Compose, a GitHub Actions security pipeline, access-control tests, backups and an audit log for Laravel, email DNS records, a privacy notice in English and Indonesian, a PP 33/2026 checklist, an incident plan, and breach notices in English and Indonesian.
- **Reports** every change with a short "Security notes" block: protected, still open, and what to do outside the code.

## Defense levels

Each level keeps everything below it and adds more. Most websites need Level 1 or 2.

| Level | For | The attacker it stops | Main defenses |
|---|---|---|---|
| 1 Hoplite | Every website | Bots that scan the internet for easy targets: open `.env` files, old software, spam forms | HTTPS, safe settings, hidden files, updates, anti-spam, backups |
| 2 Phalanx | Sites with logins | People who guess passwords, steal logins, or read other users' data by changing an ID | Password storage, login limits, per-record permission checks, safe uploads, CSP |
| 3 Spartan | Money or personal data | Fraudsters: fake payment messages, changed prices, stolen admin passwords, staff hiding theft | MFA, server-side prices, verified payments, audit log, encryption, alerts |
| 4 Titan | Software sold to many customers | Attackers who want to hit all your customers at once | Customer isolation, per-customer keys, signed updates, penetration tests |
| 5 Olympus | Banks, hospitals, government | Skilled, well-funded groups that phish staff and use ransomware | Hardware security keys, hidden admin, 24/7 monitoring, immutable backups, bug bounty |

Two add-ons work at any level: **AI features** (chatbots, AI agents) and **on-site servers** (for example a POS mini PC on a shop's WiFi).

## Install

Requirements: [Claude Code](https://code.claude.com/docs) (terminal or the VS Code extension), and Python 3.8 or newer for the scan scripts. `composer` and `npm` are optional, for dependency audits.

**As a Claude Code plugin** (easiest, and `/plugin` keeps it updated). In Claude Code, run:

```
/plugin install aegis --marketplace Wilian1717/AEGIS
```

On Claude Code older than 2.1.275, add the marketplace first with `/plugin marketplace add Wilian1717/AEGIS`, then run `/plugin install aegis@aegis`.

**On claude.ai:** download `aegis.zip` from the [latest release](https://github.com/Wilian1717/AEGIS/releases/latest) and upload it in the Skills part of claude.ai's settings.

**As a plain skill folder**, for all your projects:

```bash
# macOS / Linux
git clone https://github.com/Wilian1717/AEGIS.git ~/.claude/skills/aegis

# Windows (PowerShell)
git clone https://github.com/Wilian1717/AEGIS.git $HOME\.claude\skills\aegis
```

Or install for one project only, and commit it so your team gets it too:

```bash
git clone https://github.com/Wilian1717/AEGIS.git .claude/skills/aegis
```

No restart is needed. If Aegis doesn't show up, run `/reload-skills` in Claude Code. To update later, run `git pull` inside the `aegis` folder.

## Use it

Work normally. Aegis turns on by itself when a task touches security. Example prompts:

- "Build a register and login page for my Laravel app"
- "Add a product photo upload to the admin panel"
- "Audit this project with Aegis"
- "Use Aegis level 3 for this checkout feature"
- "Make a threat model for the new payment feature"
- "Run the Aegis probe on https://my-site.com, it's my site"

You can also call it by name with `/aegis`, choose the level yourself ("use Aegis level 2"), or turn it off for a quick prototype ("skip Aegis", or switch it off in `/skills`).

### Run the scripts yourself

```bash
# Scan a project's code and config (exit code 1 when high findings exist)
python ~/.claude/skills/aegis/scripts/aegis_scan.py --path .

# Also run composer audit and npm audit (shipping and dev-only packages reported apart)
python ~/.claude/skills/aegis/scripts/aegis_scan.py --path . --audit

# SARIF for GitHub's Security tab (or --format json for other CI)
python ~/.claude/skills/aegis/scripts/aegis_scan.py --path . --format sarif --out aegis.sarif

# Check a live site you own (any site that isn't local needs --authorized)
python ~/.claude/skills/aegis/scripts/aegis_probe.py https://your-site.com --authorized

# Also count the Supabase rows logged-out visitors can read (one HEAD request per table)
python ~/.claude/skills/aegis/scripts/aegis_probe.py https://your-site.com --authorized   --supabase-url https://abc.supabase.co --anon-key <public anon key> --tables-from .
```

Accepted risks go in `.aegisignore` in the project folder, one per line. Hidden findings don't fail CI, and they count again after the date:

```
# rule | path glob | expires | reason
laravel.idor | app/Http/Controllers/Admin/* | 2027-06-30 | admin only, every route uses can:admin
```

## What's inside

```
aegis/
├── SKILL.md            # the main playbook Claude reads when Aegis turns on
├── references/         # 27 topic guides and 13 feature recipes, opened only when a task needs them
│   ├── levels.md       # full checklist for each defense level
│   ├── threat-modeling.md, auth-sessions.md, access-control.md,
│   ├── injection-xss-ssrf.md, browser-defenses.md, file-uploads.md,
│   ├── api-abuse.md, config-deploy.md, dependencies.md, logging-monitoring.md,
│   ├── payments-privacy.md, payments-webhooks.md, privacy-laws.md, self-hosted-lan.md, ai-llm-security.md,
│   ├── security-testing.md, stack-laravel.md, stack-nextjs-supabase.md,
│   │   stack-node.md, stack-python.md, stack-wordpress.md,
│   │   stack-rails.md, stack-spring.md, stack-dotnet.md, stack-go.md, stack-firebase.md
│   ├── recipes-laravel-*.md  # auth, contact form, uploads, payments, admin, API tokens
│   ├── recipes-nextjs-*.md   # the same for Next.js with Supabase, plus shared helpers
├── scripts/
│   ├── aegis_scan.py   # static scan of code and config (Python standard library only)
│   └── aegis_probe.py  # polite, read-only check of a live site you own
└── assets/             # templates to copy into projects
    ├── nginx/security.conf
    ├── laravel/SecurityHeaders.php, laravel/AccessControlTest.php
    ├── laravel/backup-setup.md, laravel/activitylog-setup.md
    ├── nextjs/next.config.security.mjs, nextjs/proxy.ts
    ├── dns/email-auth.md
    ├── privacy/contact-form-notice.md, privacy/pp33-checklist.md, privacy/breach-notices.md
    ├── supabase/security-checks.sql
    ├── docker/docker-compose.secure.yml
    ├── ci/security.yml
    ├── security.txt
    └── incident-response.md
```

Stack coverage: deep guidance for **Laravel** (Blade, Inertia, Livewire, Alpine) and **Next.js with Supabase**, plus a guide and scan rules each for **Node APIs** (Express, NestJS) **Python** (Django, Django REST Framework, FastAPI, Flask), **WordPress** (sites, plugins, themes), and short notes with scan rules for **Rails**, **Spring Boot**, **ASP.NET Core**, **Go**, and **Firebase**. Other stacks get the core rules and topic guides.

## Token cost

Aegis loads only what a task needs:

| Part | When it loads | About |
|---|---|---|
| Name and description | Always | 256 tokens |
| SKILL.md | When a task touches security | 4,500 tokens |
| Each guide | Only the ones the task needs | 550 to 3,000 tokens |
| Each feature recipe | Only the one being built | 900 to 3,200 tokens |
| Scan scripts | Run, never read | 0 tokens |

A secure login task adds about 7,500 tokens; a full project audit about 14,000.

## Safety and limits

- Run `aegis_probe.py` only against sites you own or have written permission to test.
- Scan findings are leads to confirm, not verdicts. Neither script sees business logic.
- Aegis makes Claude a careful, security-minded developer. It doesn't replace a professional penetration test for sites that handle money or a lot of personal data.

## Standards

OWASP Top 10:2025, OWASP ASVS 5.0, OWASP Top 10 for LLM Applications 2025, NIST SP 800-63B-4, and Indonesia's UU PDP with PP 33/2026. Last reviewed December 2026.

## Roadmap

- **v3:** global version with more stacks (Node, Python, WordPress), world privacy laws, global payment gateways

## Contributing

Bug reports, false alarms, new stacks, and fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Report a security problem in Aegis itself privately, as [SECURITY.md](SECURITY.md) explains. Every push and pull request runs the tests on Windows, macOS, and Linux.

## License

[MIT](LICENSE). You may use, change, and share Aegis, including in paid work, as long as you keep the copyright and license notice.

## Changelog

Full details are in [CHANGELOG.md](CHANGELOG.md).

- **v2.6** (2026-12-24): privacy laws, payment webhooks, and breach notice templates.
  - Privacy laws guide (`references/privacy-laws.md`): who 15 privacy laws cover and their breach-notice deadlines (Indonesia, EU, UK, California, Brazil, Singapore, Thailand, Malaysia, Philippines, Vietnam, Japan, China, India, Australia, Canada), checked on 2026-12-24 against official texts, with what each means for the code and the changes to watch; the incident plan now lists other countries' clocks.
  - Payment webhooks guide (`references/payments-webhooks.md`): how Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit sign notifications and how to verify each, checked against official SDK source on 2026-12-24. Four scan rules for unverified handlers, Stripe's skip-verification call, and plain signature comparisons; new `pay-vuln` and `pay-clean` fixtures; 0 false High on 16 public payment repos.
  - Breach notice templates (`assets/privacy/breach-notices.md`) in English and Indonesian: to the people affected, to the regulator (UU PDP and GDPR contents), from a processor to its client, a public statement, a follow-up, and the breach record.
- **v2.5** (2026-12-24): the description names all 13 stacks, and the trigger test passed with 10 new messages for them (40 messages, 3 runs each: 20 of 20 on, 20 of 20 off), and test 2 with 5 new-stack tasks scored 99% with Aegis vs 71% without; short notes for Rails, Spring Boot, ASP.NET Core, Go, and Firebase (one small guide each) with 38 scan rules and 3 project checks (SQL built from strings, unescaped output, shell commands, CSRF turned off, open redirects, unsafe deserialization, TLS checks off, secrets in appsettings, Actuator and H2 exposure, `text/template`, server timeouts, open or test-mode Firebase rules, CORS with any origin and credentials, unsupported Rails and .NET versions, Gin's proxy trust). WordPress guide (`references/stack-wordpress.md`) with 17 scan checks (SQL built with variables in `$wpdb`, REST routes without `permission_callback`, AJAX and admin-post handlers that skip the nonce or capability check, `is_admin()` as a permission check, unescaped request data in output, `wp_redirect`, `unserialize` and `extract` on request data, logins by a request ID, raw uploads, `wp-config.php` debug, salts, file editing, committed secrets, missing headers and login limits, and a WordPress version table); the probe checks WordPress sites for an old version, a public `debug.log`, the REST users list, and XML-RPC. Python guide for Django, DRF, FastAPI, and Flask (`references/stack-python.md`) with 26 scan checks (raw SQL with f-strings or %, shell commands, eval, mass assignment from the request, secret keys and DEBUG in code, TLS off, unverified JWTs, pickle and unsafe YAML, `|safe` and `mark_safe`, open redirects, file paths, `fields = "__all__"`, tar extraction, proxy trust, DRF's open default, Django deployment settings, a Django version table). Node guide for Express and NestJS (`references/stack-node.md`, facts checked 2026-12-24) and 16 scan rules for it: raw SQL with variables, mass assignment from `req.body`, shell commands, session secrets in code, `trust proxy` true, file paths and redirects from the request, error stacks, MongoDB `$where`, ValidationPipe without whitelist, unvalidated Nest bodies, missing security headers, and more.
- **v2.4** (2026-12-24): MIT license, contributing guide, security policy, issue and pull request templates, tests in GitHub Actions on Windows, macOS, and Linux (Python 3.8 and newest), release workflow that attaches the skill package, and install as a Claude Code plugin.
- **v2.3** (2026-12-23): with/without tests (98% vs 59%) and trigger tests passed; default rate limits table, fake-success honeypot, ID checks, local development notes for CSP and HSTS; secure feature recipes for Laravel and Next.js (login, reset, contact form, upload, checkout, admin, API tokens, webhooks); the contact form recipes ship a Turnstile check that is off until set up; the Next.js helpers include the session refresh `proxy.ts`; the CSRF check knows Laravel 13's `preventRequestForgery`; audits give every scan finding a verdict; PIN sign-in only for low-power staff roles; React2Shell fixed versions; the scan flags Next.js versions below the last security release; the description names search, own records, exports, and chatbots; `--audit` shows one finding per composer package and the npm fix version.
- **v2.2** (2026-12-11): far fewer scan false alarms; 15 new scan checks for Laravel, Next.js, and Supabase, including secrets in git history; `.aegisignore` and SARIF; `--audit` splits shipping and dev-only packages; probe CDN and Supabase checks; the audit scorecard; 5 new templates.
- **v2.0** (2026-12-10): renamed to Aegis; five defense levels; scan and probe scripts; ten templates; guides for AI features, threat modeling, and security testing.
- **v1.0** (2026-12-10): first version, `web-security-defense`.
