# Aegis: website defense skill for Claude

Aegis is a Claude skill that makes Claude build websites with security already built in, check the result with real scans, and tell you plainly what is protected and what is still open.

Without Aegis, Claude writes code that works but can forget security steps. With Aegis, Claude follows the same security checklist every time.

> **Status:** v2.0 (December 2026). The scan scripts are tested on sample projects with planted bugs. Side-by-side tests on real projects (with and without Aegis) are next.

## What it does

- **Builds features secure by default.** Ask for a login, an upload, a payment, or an admin page, and validation, permission checks, rate limits, and safe settings go in without being asked.
- **Picks a defense level** from 1 (every website) to 5 (banks and hospitals), based on what the site holds, and says which level it applied.
- **Audits a project.** A static scan finds risky code and config and reports each problem with the file, the line, and the fix. Every full audit ends with a scorecard of the level's checklist: done, partial, missing, can't check, or not needed.
- **Checks a live site you own** from the outside: HTTPS, headers, cookies, exposed `.env` or `.git` files, debug pages, and secrets in public JavaScript.
- **Ships ready-made templates:** Nginx config, Laravel middleware, Next.js CSP, Docker Compose, a GitHub Actions security pipeline, access-control tests, and an incident plan.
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

Install for all your projects:

```bash
# macOS / Linux
git clone https://github.com/YOUR-USERNAME/AEGIS.git ~/.claude/skills/aegis

# Windows (PowerShell)
git clone https://github.com/YOUR-USERNAME/AEGIS.git $HOME\.claude\skills\aegis
```

Or install for one project only, and commit it so your team gets it too:

```bash
git clone https://github.com/YOUR-USERNAME/AEGIS.git .claude/skills/aegis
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

# Also run composer audit and npm audit, and save a JSON report for CI
python ~/.claude/skills/aegis/scripts/aegis_scan.py --path . --audit --format json --out aegis-report.json

# Check a live site you own (any site that isn't local needs --authorized)
python ~/.claude/skills/aegis/scripts/aegis_probe.py https://your-site.com --authorized
```

## What's inside

```
aegis/
├── SKILL.md            # the main playbook Claude reads when Aegis turns on
├── references/         # 17 short guides, opened only when a task needs them
│   ├── levels.md       # full checklist for each defense level
│   ├── threat-modeling.md, auth-sessions.md, access-control.md,
│   ├── injection-xss-ssrf.md, browser-defenses.md, file-uploads.md,
│   ├── api-abuse.md, config-deploy.md, dependencies.md, logging-monitoring.md,
│   ├── payments-privacy.md, self-hosted-lan.md, ai-llm-security.md,
│   ├── security-testing.md, stack-laravel.md, stack-nextjs-supabase.md
├── scripts/
│   ├── aegis_scan.py   # static scan of code and config (Python standard library only)
│   └── aegis_probe.py  # polite, read-only check of a live site you own
└── assets/             # templates to copy into projects
    ├── nginx/security.conf
    ├── laravel/SecurityHeaders.php, laravel/AccessControlTest.php
    ├── nextjs/next.config.security.mjs, nextjs/proxy.ts
    ├── supabase/security-checks.sql
    ├── docker/docker-compose.secure.yml
    ├── ci/security.yml
    ├── security.txt
    └── incident-response.md
```

Stack coverage: deep guidance for **Laravel** (Blade, Inertia, Livewire, Alpine) and **Next.js with Supabase**. Other stacks get the core rules and topic guides.

## Token cost

Aegis loads only what a task needs:

| Part | When it loads | About |
|---|---|---|
| Name and description | Always | 230 tokens |
| SKILL.md | When a task touches security | 3,650 tokens |
| Each guide | Only the ones the task needs | 550 to 2,550 tokens |
| Scan scripts | Run, never read | 0 tokens |

A secure login task adds about 7,000 tokens; a full project audit about 13,500.

## Safety and limits

- Run `aegis_probe.py` only against sites you own or have written permission to test.
- Scan findings are leads to confirm, not verdicts. Neither script sees business logic.
- Aegis makes Claude a careful, security-minded developer. It doesn't replace a professional penetration test for sites that handle money or a lot of personal data.

## Standards

OWASP Top 10:2025, OWASP ASVS 5.0, OWASP Top 10 for LLM Applications 2025, NIST SP 800-63B-4, and Indonesia's UU PDP with PP 33/2026. Last reviewed December 2026.

## Roadmap

- **v2.1:** lighter SKILL.md, real with/without tests, default rate limits, secure feature recipes
- **v2.2:** smarter scan (ignore file, GitHub Security tab), more templates, changelog
- **v3:** global version with more stacks (Node, Python, WordPress), world privacy laws, global payment gateways

## Changelog

- **v2.1** (in progress): audit scorecard at the end of every full audit (done, partial, missing, can't check, not needed, plus a score).
- **v2.0** (2026-12-10): renamed to Aegis; five defense levels; scan and probe scripts; ten templates; guides for AI features, threat modeling, and security testing.
- **v1.0** (2026-12-10): first version, `web-security-defense`.
