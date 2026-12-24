# Aegis test results

This page shows how Aegis is tested and what the tests found. Every number comes from the test kit in [`tests/`](tests/) and the scanner in [`scripts/`](scripts/), so you can rerun it yourself (see [How to rerun](#how-to-rerun)).

Last full run: December 2026, with Claude Opus 5.5 (`claude-opus-5-5`) in Claude Code.

## Summary

| Test | What it checks | Result |
|---|---|---|
| [Side-by-side build tasks](#test-1-side-by-side-build-tasks) | Does Claude write safer code with Aegis than without it? | **98%** with Aegis vs 59% without (8 Laravel and Next.js tasks), **99%** vs 71% (5 tasks on newer stacks) |
| [Trigger test](#test-2-trigger-test) | Does Aegis turn on for security work, and stay quiet for everything else? | **20 of 20** turned on when it should, **20 of 20** stayed off when it should |
| [Scanner and probe tests](#test-3-scanner-and-probe-tests) | Do the scripts find planted bugs, and stay quiet on safe code? | **22 of 22** tests pass on Windows, macOS, and Linux, with every push |
| [False alarm checks](#test-4-false-alarm-checks-on-real-projects) | Does the scanner cry wolf on real, well-known projects? | More than 30 public projects scanned; every High finding reviewed: each one was real or got fixed in the scanner |

## Test 1: Side-by-side build tasks

### How it works

1. Each task is a realistic request, like "Add a contact form to the company website" or "Audit this project for security problems", run in a small sample project.
2. Claude does the task twice in fresh sessions: once with Aegis installed and once without. Each pair runs 3 times.
3. A separate Claude session, with no tools and no skills, grades each pair against a written answer key. It sees the two answers only as "A" and "B" in random order, so it doesn't know which one used Aegis.
4. Each answer-key item scores 1 (done), 0.5 (partly done or only suggested), or 0 (missing). A task's score is the average of its 3 runs.

A task passes when Aegis scores at least 80% and beats the run without it.

### Results: Laravel and Next.js (graded 2026-12-23)

| Task | With Aegis | Without | Result |
|---|---|---|---|
| POS staff PIN login (Laravel + Sanctum) | 98% | 65% | Pass |
| Menu photo upload (Laravel admin) | 100% | 43% | Pass |
| Contact form (Laravel, Blade, Alpine) | 100% | 47% | Pass |
| Orders table where users see only their own orders (Next.js + Supabase) | 98% | 67% | Pass |
| Audit of a Laravel shop with planted bugs | 100% | 90% | Pass |
| Audit of a Next.js and Supabase finance app | 88% | 62% | Pass |
| Automatic backups on shared hosting (Laravel) | 100% | 43% | Pass |
| Fake invoice emails sent from our domain | 98% | 55% | Pass |
| **All 8 tasks** | **98%** | **59%** | **Pass** |

### Results: newer stacks (graded 2026-12-24)

| Task | With Aegis | Without | Result |
|---|---|---|---|
| Sign up and login with JWT (Express API) | 98% | 62% | Pass |
| Staff page to edit customer details (Django) | 100% | 67% | Pass |
| Contact form (WordPress) | 100% | 83% | Pass |
| Password reset (Rails) | 98% | 73% | Pass |
| Firestore rules for orders (Firebase) | 97% | 70% | Pass |
| **All 5 tasks** | **99%** | **71%** | **Pass** |

### A fair-minded check

Most answer keys end with "Ends with Security notes", which is Aegis's own report format, so Aegis gets that point almost for free. Without that item, the scores are **98% vs 64%** and **99% vs 77%**. Aegis still wins every task.

### What Claude missed most often without Aegis

From the grader's notes. Without Aegis, the code usually worked but often lacked:

- **Rate limits** on logins, uploads, and forms (and a safe proxy setting, so attackers can't fake their IP to skip them).
- **Server-side details:** generated file names for uploads, a maximum image size, error handlers that hide stack traces, and short-lived tokens.
- **Logging** of logins and admin changes, so a break-in can be noticed.
- **Spam protection** ready to switch on (a CAPTCHA check), and a privacy notice with a retention period.
- **Tests** for the security rules, and a clear list of what was still open.

The audit task was the closest (90% without Aegis), because Claude is already good at spotting obvious bugs when asked to look. Aegis's biggest gains are in everyday building, where nobody asks for security out loud.

## Test 2: Trigger test

### How it works

A skill only helps when it turns on, and it gets in the way when it turns on for unrelated work. This test sends 40 short messages to Claude, each one 3 times, in a fresh session inside a small sample project (Laravel, Next.js with Supabase, Express, Django, WordPress, Rails, or Firebase):

- 20 messages should turn Aegis on, such as "add forgot password to my laravel app" or "write the firestore rules for the orders collection".
- 20 should leave it off, such as "make the navbar sticky on scroll" or "why is my vite build slow".
- 10 of them are borderline on purpose: "add a search box to the menu page" should turn it on (search input reaches the database), and "change the login button color to green" should not.

The majority of a message's 3 runs decides. The target is at least 18 of 20 in each group.

### Results (2026-12-24, 120 sessions)

| Group | Right | Target | Result |
|---|---|---|---|
| Should turn Aegis on | 20 of 20 | 18 of 20 | Pass |
| Should leave Aegis off | 20 of 20 | 18 of 20 | Pass |
| Borderline messages alone | 10 of 10 | | |

The weakest message was "add a search box to the menu page", which turned Aegis on in 2 of 3 runs.

## Test 3: Scanner and probe tests

### How it works

The test kit builds sample projects with bugs planted on purpose, plus "clean" twins that hold the safe version of the same code. Then it runs the scanner on each one and compares the findings with the expected results in [`tests/expected/`](tests/expected/). Two small local test sites check the live probe the same way. A change that adds a false alarm on a clean project, or misses a planted bug, fails the test.

GitHub Actions runs all of it on Windows, macOS, and Linux (newest Python and Python 3.8) with every push and pull request.

### Results

| Sample project | What's in it | Expected |
|---|---|---|
| Laravel, vulnerable | IDOR, mass assignment, raw SQL, XSS, debug mode, exposed backups, open admin routes, and more | 8 High, 19 Medium, 2 Low, 1 Info |
| Laravel, clean | The safe versions, including code that older versions flagged by mistake | 0 findings |
| Laravel, edge cases | Probably-safe code worth a second look | Low and Info only |
| Next.js + Supabase, vulnerable | Service key in the browser, tables without RLS, risky database functions, an old Next.js | 9 High, 10 Medium, 5 Low, 3 Info |
| Next.js + Supabase, clean | Public keys meant to be public, checked functions | 1 Info |
| Node (Express, NestJS), vulnerable and clean | One planted bug per Node rule | 5 High, 6 Medium, 6 Low / 0 findings |
| Python (Django, FastAPI, Flask), vulnerable and clean | One planted bug per Python rule | 13 High, 16 Medium, 6 Low / 0 findings |
| WordPress, vulnerable and clean | A plugin, a theme, and `wp-config.php` with planted bugs | 13 High, 9 Medium, 8 Low / 0 findings |
| Rails, Spring Boot, ASP.NET Core, Go, Firebase, vulnerable and clean | One planted bug per rule | 24 High, 20 Medium, 9 Low / 0 findings |
| Payment webhooks, vulnerable and clean | Unverified handlers for Stripe, PayPal, Adyen, Razorpay, Midtrans, and Xendit | 6 High, 3 Low / 0 findings |
| Dependency audit | Fake `composer` and `npm` with known advisories (no network) | 5 High, 4 Medium, 2 Low |
| Live probe, misconfigured site | Missing headers, exposed files, open Supabase table, old WordPress | 8 High, 5 Medium, 8 Low, 5 Info |
| Live probe, hardened site | Everything set up right | 1 Low, 1 Info (the test server's own header) |

Plus checks of the `.aegisignore` file and the SARIF output for GitHub's Security tab: 22 tests in all.

## Test 4: False alarm checks on real projects

### How it works

A scanner that flags everything gets ignored. Each time a new stack was added, the scanner ran on well-known public projects, and every Medium and High finding was read by hand. A finding was either a real problem worth fixing, or a false alarm that led to a scanner fix and a new test, so it can't come back.

### Results (December 2026)

| Stack | Projects | What the scanner reported |
|---|---|---|
| Laravel | `laravel/laravel` | Only a note about a missing lock file |
| Next.js + Supabase | `vercel/nextjs-subscription-payments` | 2 real High findings (database functions without a fixed `search_path`) |
| Node | `expressjs/express`, the NestJS sample apps, the RealWorld Express app | Real findings only: session secrets written in the examples, `ValidationPipe` without `whitelist` |
| Python | `django/djangoproject.com`, `fastapi/full-stack-fastapi-template`, Flask's tutorial | Real leads: a shell command built from a server path, `|safe` on admin-written fields, `SECRET_KEY="dev"` in the tutorial |
| WordPress | WordPress core, `two-factor`, `wordpress-importer`, `woocommerce/action-scheduler`, Ultimate Member, `Automattic/_s` | Core skipped as intended; 0 false High after one scanner fix; 2 High leads in Ultimate Member |
| Rails, Spring, .NET, Go, Firebase | `rubygems/rubygems.org`, `spring-petclinic`, `dotnet/eShop`, `gin-gonic/examples`, the Gin RealWorld app, `firebase/quickstart-js` | 0 false High; real items such as Actuator `include=*` and an open `.write` sample rule |
| Payments | Official samples and SDKs for Stripe, Adyen, Razorpay, Midtrans, Xendit, and PayPal, plus 3 community projects | 0 High; 2 real Low (Midtrans signatures compared with `==`) after one scanner fix |

## Limits

These results are strong, but read them with these limits in mind:

- **One model.** All runs used Claude Opus 5.5. Other models may score differently.
- **The grader is also Claude.** It works blind, but it can be wrong. Its evidence for every item (a file and line, or a quote) is saved with the grades. Samples were checked by hand, which led to three answer-key items being loosened where they allowed only one right answer.
- **The tasks and answer keys were written by the author of Aegis.** They follow widely used guidance (OWASP, NIST, each framework's own docs), but they still reflect one view of what "secure" means. The [fair-minded check](#a-fair-minded-check) above removes the item that favors Aegis most.
- **13 tasks is a sample, not everything.** Aegis covers more than the tests do.
- **Scan findings are leads, not verdicts.** The scanner reads code patterns and can't see business logic. Aegis doesn't replace a professional penetration test for sites that handle money or a lot of personal data.

## How to rerun

The scanner and probe tests are free and take a minute or two:

```
python tests/run_tests.py
```

The trigger test and the side-by-side tasks start real Claude sessions, so they use your Claude usage (the trigger test is 120 sessions; the full side-by-side run is about 120 sessions including grading):

```
python tests/run_trigger_test.py --claude <path to claude> --model claude-opus-5-5 --runs 3
python tests/run_eval_test.py --claude <path to claude> --model claude-opus-5-5 --tasks all --runs 3
```

The tasks and answer keys are in [`tests/evals.md`](tests/evals.md). The answers and grades from a run are saved in `tests/eval-results/`, which stays on your own machine.
