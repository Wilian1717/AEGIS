<p align="center">
  <img src=".github/banner.png" alt="aegis: Defense built in, not bolted on." width="100%">
</p>

<p align="center">
  <b>A website defense skill for Claude: security built in while Claude writes the code, checked with real scans, and reported in plain words.</b><br>
  Secure features · 5 defense levels · project audits · live site checks · 13 stacks · privacy laws · payment webhooks
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://github.com/Wilian1717/AEGIS/releases/latest"><img src="https://img.shields.io/badge/version-3.0-blue" alt="Version 3.0"></a>
  <img src="https://img.shields.io/badge/stacks-13-555" alt="13 stacks">
  <img src="https://img.shields.io/badge/OWASP%20Top%2010-2025-555" alt="OWASP Top 10:2025">
  <img src="https://img.shields.io/badge/with%20Aegis-98%25%20vs%2059%25-2ea44f" alt="Tests: 98% with Aegis vs 59% without">
  <a href="https://github.com/Wilian1717/AEGIS/actions/workflows/tests.yml"><img src="https://github.com/Wilian1717/AEGIS/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
</p>

<p align="center">
  <a href="#why-aegis">Why Aegis</a> ·
  <a href="#proof">Proof</a> ·
  <a href="#what-you-get">Features</a> ·
  <a href="#defense-levels">Levels</a> ·
  <a href="#coverage">Coverage</a> ·
  <a href="#install">Install</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#whats-inside">What's inside</a> ·
  <a href="#contributing">Contributing</a>
</p>

---

## Why Aegis

Without Aegis, Claude writes code that works but can forget security steps: a missing permission check, a webhook that trusts anyone, a secret in the browser. With Aegis, Claude follows the same security checklist every time, checks its own work with scan scripts, and tells you what is protected and what is still open.

**How it works**

1. **Notices** when a task touches security (a login, a form, a payment, an upload, a deploy), even if you never say "security".
2. **Picks a defense level** from 1 to 5 based on what the site holds, and says which one it used.
3. **Builds it secure** using guides and ready-made recipes for your stack.
4. **Checks the result** with a static scan and, for a live site you own, a polite read-only probe.
5. **Reports** a short "Security notes" block: protected, still open, and what to do outside the code.

## Proof

Every number below comes from tests run with this repo's test kit (`tests/`) between 2026-12-11 and 2026-12-24. **How the tests work, every task's score, and the limits: [RESULTS.md](RESULTS.md).**

| Test | Result |
|---|---|
| Side-by-side build tasks, Laravel and Next.js (8 tasks, 3 runs each, blind grader) | **98%** with Aegis, 59% without |
| Side-by-side build tasks, newer stacks: Express, Django, WordPress, Rails, Firebase (5 tasks, 3 runs each) | **99%** with Aegis, 71% without |
| Turns on when it should (security tasks) | **20 of 20** |
| Stays off when it should (other tasks) | **20 of 20** |
| Scan and probe tests: 17 sample projects with planted bugs or safe look-alikes, plus 2 test sites | 22 tests, all pass on Windows, macOS, and Linux with every push |
| False alarm checks on real public projects (Laravel, Next.js, Express, Django, WordPress, Rails, Spring, .NET, Go, Firebase, payment samples) | More than 30 projects; every High finding read by hand, and each false alarm fixed in the scanner |

## What you get

| Feature | What it does |
|---|---|
| **Secure features by default** | Ask for a login, an upload, a checkout, or an admin page. Validation, permission checks, rate limits, and safe settings go in without you asking. |
| **Project audits** | A static scan points to each risky line with the file, the line, and the fix, and every full audit ends with a scorecard: done, partial, missing, can't check, or not needed. |
| **Live site checks** | A polite, read-only probe of a site you own: HTTPS, headers, cookies, exposed `.env` or `.git` files, debug pages, secrets in public JavaScript, CDN, and Supabase rows open to logged-out visitors. |
| **CI ready** | SARIF output for GitHub's Security tab, and an `.aegisignore` file for accepted risks, each with a reason and an expiry date. |
| **Templates** | Nginx, Laravel middleware, a Next.js CSP, Docker Compose, a GitHub Actions security pipeline, access-control tests, backups, email DNS records, privacy notices, an incident plan, and breach notices in English and Indonesian. |
| **Plain reports** | Every change ends with short Security notes: what is protected, what is still open, and what to do outside the code. |

## Defense levels

Aegis sizes the defenses to what your site holds, not how big it is. Each level includes everything below it, and most sites need Level 1 or 2. Aegis picks the level for you and says why, or you choose: *"use Aegis level 3"*.

### Level 1 · Hoplite
**Who needs it:** every website, even a one-page brochure.<br>
**Stops:** bots that scan the internet for easy targets, like open `.env` files, old software, and spam forms.<br>
**Adds:** HTTPS, safe settings, hidden files, updates, anti-spam, backups.

### Level 2 · Phalanx
**Who needs it:** any site where people log in.<br>
**Stops:** password guessing, stolen logins, and reading other people's data by changing an ID in the URL.<br>
**Adds:** strong password storage, login limits, a permission check on every record, safe uploads, a content security policy.

### Level 3 · Spartan
**Who needs it:** sites that take money or hold personal data.<br>
**Stops:** fraud: fake payment messages, changed prices, stolen admin passwords, staff covering their tracks.<br>
**Adds:** two-factor login, prices set on the server, verified payments, an audit log, encryption, alerts.

### Level 4 · Titan
**Who needs it:** software you sell to many businesses (SaaS).<br>
**Stops:** one attack that reaches all your customers at once.<br>
**Adds:** customer isolation, separate keys per customer, signed updates, penetration tests.

### Level 5 · Olympus
**Who needs it:** banks, hospitals, and government.<br>
**Stops:** skilled, well-funded groups that phish staff and use ransomware.<br>
**Adds:** hardware security keys, a hidden admin, 24/7 monitoring, backups that can't be changed, a bug bounty.

**Add-ons at any level:** AI features (chatbots, AI agents) and on-site servers (for example a POS mini PC on a shop's WiFi).

## Coverage

| Area | What Aegis knows |
|---|---|
| Deep stack guides | **Laravel** (Blade, Inertia, Livewire, Alpine) and **Next.js with Supabase**, with step-by-step recipes for login, password reset, contact forms, uploads, checkout, admin pages, and API tokens |
| Stack guides with scan rules | **Node** (Express, NestJS), **Python** (Django, DRF, FastAPI, Flask), **WordPress** (sites, plugins, themes) |
| Short notes with scan rules | **Rails**, **Spring Boot**, **ASP.NET Core**, **Go**, **Firebase** |
| Payments | Webhook signatures for **Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit**, server-side prices, idempotent payment handling |
| Privacy laws | Breach-notice deadlines for **14 laws**: Indonesia, EU, UK, California, Brazil, Singapore, Thailand, Malaysia, Vietnam, Japan, China, India, Australia, Canada, plus breach notice templates in English and Indonesian |
| Topics | Auth and sessions, access control, injection and XSS, CSRF, CORS, headers and CSP, uploads, rate limits and bots, secrets, deployment, Docker, dependencies, logging, incident response, AI and LLM features, on-site and LAN servers |

Other stacks still get the core rules and topic guides.

### OWASP Top 10:2025

The [OWASP Top 10](https://owasp.org/Top10/) is the best-known list of the most common web security risks. Aegis covers all ten. The scanner catches five of them well because they show up as patterns in code. The rest depend on design and setup, so Aegis covers them with guides, checklists, and questions for you.

| Risk | How Aegis covers it |
|---|---|
| A01 Broken Access Control | Permission checks on every record; scan rules for missing checks in Laravel, Next.js, WordPress, Supabase, and Firebase |
| A02 Security Misconfiguration | Safe settings and headers; scan rules for debug mode and public secrets; the live probe |
| A03 Software Supply Chain Failures | Dependency audits and version checks for Next.js, Django, WordPress, Rails, and .NET |
| A04 Cryptographic Failures | Modern password storage, no TLS shortcuts, secrets kept out of code and browsers |
| A05 Injection | Scan rules for SQL, shell commands, and unescaped output in all 13 stacks |
| A06 Insecure Design | Threat modeling, prices set on the server, the five defense levels |
| A07 Authentication Failures | Login limits, safe sessions, and ready-made login and reset recipes |
| A08 Software or Data Integrity Failures | Payment webhook signature checks and unsafe deserialization rules |
| A09 Security Logging and Alerting Failures | What to log and alert on, an incident plan, and breach notice templates |
| A10 Mishandling of Exceptional Conditions | Fail safely with generic errors; scan rules for leaked stack traces |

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

Every answer that touches security ends with a short report like this one (an example for a login page):

```
### Security notes (Aegis Level 2 Phalanx)
Protected:
- Passwords hashed with the framework's default (app/Models/User.php)
- Login limited to 5 tries per minute per email and IP (routes/auth.php)
- Session renewed after login, cookies Secure and HttpOnly (config/session.php)
Still open:
- [Medium] No two-factor login for admins -> add it before launch
Do outside the code:
- Set APP_DEBUG=false in the production .env
Next level adds:
- Two-factor login, an audit log of admin actions, and alerts
```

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

## Token cost

Aegis loads only what a task needs:

| Part | When it loads | About |
|---|---|---|
| Name and description | Always | 256 tokens |
| SKILL.md | When a task touches security | 4,500 tokens |
| Each guide | Only the ones the task needs | 550 to 3,300 tokens |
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

- **Done:** sharing kit and CI (v2.4), 13 stacks (v2.5), privacy laws, payment webhooks, and breach notices (v2.6), and the first public release with published test results (v3.0).
- **Next:** listings on skill registries, and the stacks and fixes that users ask for most.
- Ideas and requests are welcome in the issues.

## Contributing

Bug reports, false alarms, new stacks, and fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Report a security problem in Aegis itself privately, as [SECURITY.md](SECURITY.md) explains. Every push and pull request runs the tests on Windows, macOS, and Linux.

## License

[MIT](LICENSE). You may use, change, and share Aegis, including in paid work, as long as you keep the copyright and license notice.

## Changelog

Full details are in [CHANGELOG.md](CHANGELOG.md).

- **v3.0** (2026-12-24): first public release: new logo and README, an OWASP Top 10:2025 map, published test results in [RESULTS.md](RESULTS.md), clearer law labels ("not verified, please double check"), and pinned GitHub Actions.
- **v2.6** (2026-12-24): privacy laws guide (15 laws and their breach-notice deadlines), payment webhooks guide for 6 providers with 4 new scan rules, breach notice templates in English and Indonesian.
- **v2.5** (2026-12-24): 13 stacks: guides and scan rules for Node, Python, and WordPress, short notes for Rails, Spring Boot, ASP.NET Core, Go, and Firebase; trigger test 40 of 40; 99% vs 71% on the new stacks.
- **v2.4** (2026-12-24): MIT license, contributing guide, security policy, CI on Windows, macOS, and Linux, release workflow, and install as a Claude Code plugin.
- **v2.3** (2026-12-23): side-by-side tests (98% vs 59%) and trigger tests passed; secure feature recipes for Laravel and Next.js; default rate limits; React2Shell fixed versions.
- **v2.2** (2026-12-11): far fewer scan false alarms, 15 new scan checks, `.aegisignore` and SARIF, probe CDN and Supabase checks, the audit scorecard, 5 new templates.
- **v2.0** (2026-12-10): renamed to Aegis; five defense levels; scan and probe scripts; ten templates.
- **v1.0** (2026-12-10): first version, `web-security-defense`.
