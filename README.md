<p align="center">
  <img src=".github/banner.png" alt="aegis: Defense built in, not bolted on." width="100%">
</p>

<p align="center">
  <b>A website defense skill for Claude: security built in while Claude writes the code, checked with real scans, and reported in plain words.</b><br>
  Secure features · 5 defense levels · project audits · live site checks · 13 stacks · privacy laws · payment webhooks
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://github.com/Wilian1717/AEGIS/releases/latest"><img src="https://img.shields.io/badge/version-2.6-black" alt="Version 2.6"></a>
  <img src="https://img.shields.io/badge/stacks-13-555" alt="13 stacks">
  <img src="https://img.shields.io/badge/OWASP%20Top%2010-2025-555" alt="OWASP Top 10:2025">
  <img src="https://img.shields.io/badge/with%20Aegis-98%25%20vs%2059%25-2ea44f" alt="Tests: 98% with Aegis vs 59% without">
  <a href="https://github.com/Wilian1717/AEGIS/actions/workflows/tests.yml"><img src="https://github.com/Wilian1717/AEGIS/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
</p>

<p align="center">
  <a href="#why-aegis">Why Aegis</a> ·
  <a href="#proof">Proof</a> ·
  <a href="#install">Install</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#defense-levels">Levels</a> ·
  <a href="#coverage">Coverage</a> ·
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

Every number below comes from tests run with this repo's test kit (`tests/`) between 2026-12-11 and 2026-12-24.

| Test | Result |
|---|---|
| Side-by-side build tasks, Laravel and Next.js (8 tasks, 3 runs each, blind grader) | **98%** with Aegis, 59% without |
| Side-by-side build tasks, newer stacks: Express, Django, WordPress, Rails, Firebase (5 tasks, 3 runs each) | **99%** with Aegis, 71% without |
| Turns on when it should (security tasks) | **20 of 20** |
| Stays off when it should (other tasks) | **20 of 20** |
| Scan and probe tests: 17 sample projects with planted bugs or safe look-alikes, plus 2 test sites | 22 tests, all pass on Windows, macOS, and Linux with every push |
| False alarm checks on real public projects (Laravel, Next.js, Express, Django, WordPress, Rails, Spring, .NET, Go, Firebase, payment samples) | More than 30 projects; every High finding was reviewed and either real or fixed in the scanner |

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

## Coverage

| Area | What Aegis knows |
|---|---|
| Deep stack guides | **Laravel** (Blade, Inertia, Livewire, Alpine) and **Next.js with Supabase**, with step-by-step recipes for login, password reset, contact forms, uploads, checkout, admin pages, and API tokens |
| Stack guides with scan rules | **Node** (Express, NestJS), **Python** (Django, DRF, FastAPI, Flask), **WordPress** (sites, plugins, themes) |
| Short notes with scan rules | **Rails**, **Spring Boot**, **ASP.NET Core**, **Go**, **Firebase** |
| Payments | Webhook signatures for **Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit**, server-side prices, idempotent payment handling |
| Privacy laws | Breach-notice deadlines for **15 laws**: Indonesia, EU, UK, California, Brazil, Singapore, Thailand, Malaysia, Philippines, Vietnam, Japan, China, India, Australia, Canada, plus breach notice templates in English and Indonesian |
| Topics | Auth and sessions, access control, injection and XSS, CSRF, CORS, headers and CSP, uploads, rate limits and bots, secrets, deployment, Docker, dependencies, logging, incident response, AI and LLM features, on-site and LAN servers |

Other stacks still get the core rules and topic guides.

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

- **Done:** v3 parts 1 to 3: sharing kit and CI (v2.4), 13 stacks (v2.5), privacy laws, payment webhooks, and breach notices (v2.6).
- **Next, v3.0:** go public: published test results and listings on skill registries.
- Ideas and requests are welcome in the issues.

## Contributing

Bug reports, false alarms, new stacks, and fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Report a security problem in Aegis itself privately, as [SECURITY.md](SECURITY.md) explains. Every push and pull request runs the tests on Windows, macOS, and Linux.

## License

[MIT](LICENSE). You may use, change, and share Aegis, including in paid work, as long as you keep the copyright and license notice.

## Changelog

Full details are in [CHANGELOG.md](CHANGELOG.md).

- **v2.6** (2026-12-24): privacy laws guide (15 laws and their breach-notice deadlines), payment webhooks guide for 6 providers with 4 new scan rules, breach notice templates in English and Indonesian.
- **v2.5** (2026-12-24): 13 stacks: guides and scan rules for Node, Python, and WordPress, short notes for Rails, Spring Boot, ASP.NET Core, Go, and Firebase; trigger test 40 of 40; 99% vs 71% on the new stacks.
- **v2.4** (2026-12-24): MIT license, contributing guide, security policy, CI on Windows, macOS, and Linux, release workflow, and install as a Claude Code plugin.
- **v2.3** (2026-12-23): side-by-side tests (98% vs 59%) and trigger tests passed; secure feature recipes for Laravel and Next.js; default rate limits; React2Shell fixed versions.
- **v2.2** (2026-12-11): far fewer scan false alarms, 15 new scan checks, `.aegisignore` and SARIF, probe CDN and Supabase checks, the audit scorecard, 5 new templates.
- **v2.0** (2026-12-10): renamed to Aegis; five defense levels; scan and probe scripts; ten templates.
- **v1.0** (2026-12-10): first version, `web-security-defense`.
