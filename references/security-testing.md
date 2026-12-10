# Security testing

## Tests to write (Level 2 and up)

- **Access control** for every protected resource: logged out, missing permission, another user's or another tenant's record, mass-assigning a protected field, a tampered price or total. Template: `assets/laravel/AccessControlTest.php` (Pest). In Next.js, cover the same cases against Route Handlers and Server Actions with Vitest or Playwright.
- **Validation:** oversized, empty, wrong-type, negative, and boundary values for every risky input.
- **Rate limits:** the attempt after the limit is refused. Fortify's `throttle:login` returns 429; Breeze's login request returns a 422 validation error with a throttle message instead.
- **Webhooks:** a request with a bad or missing signature is rejected, and a duplicate event is ignored.
- **Uploads:** a renamed `.php` file and an SVG containing a script are rejected.
- **Regression:** every security bug you fix gets a test that fails without the fix.

## Scanners

| Tool | Finds | When |
|---|---|---|
| `scripts/aegis_scan.py` | Stack-specific risky patterns, secrets, and config mistakes | Every change and in CI |
| `scripts/aegis_probe.py` | Live config: HTTPS, headers, cookies, CORS, exposed files, debug pages, secrets in bundles | After each deploy, on the user's own sites |
| `composer audit`, `npm audit` | Packages with known vulnerabilities | CI and weekly |
| gitleaks or trufflehog | Secrets in code and git history | CI, and before making a repo public |
| Semgrep (`p/default`, plus `p/php`, `p/javascript`, `p/typescript`) | Risky code patterns across languages | CI on every pull request |
| ZAP baseline scan | Passive issues on a running staging site | Before each release |
| Trivy or Docker Scout | Vulnerable OS packages and libraries in container images | On every image build |
| Supabase Security Advisor and `assets/supabase/security-checks.sql` | RLS gaps, open policies, risky functions and views | Before launch and after migrations |
| MDN HTTP Observatory | Headers and TLS from the outside | After deploy |

A ready CI pipeline is in `assets/ci/security.yml`.

## Pull request checklist

- New route, action, job, or tool: authenticated? authorized per record? validated? rate limited?
- New query: parameters bound? scoped to the user or tenant?
- New output of user content: escaped or sanitized?
- New dependency: needed, maintained, from the real publisher?
- New config or secret: out of git and out of the client bundle?
- New file handling: type, size, name, and storage location checked?
- New AI feature: output handled as untrusted, tools least-privilege?

## Penetration tests

- Level 4 and up: an external test before launch and once a year. Level 5 adds a bug bounty and red-team exercises.
- Prepare a staging copy with fake data, a test account for each role, the scope in writing, and a list of what changed since the last test.
- Afterwards, fix High findings before launch, add a regression test for each finding, and have the testers re-check the fixes.

## OWASP ASVS 5.0

Use the Application Security Verification Standard for a structured review. Level 1 covers the basics every app needs, Level 2 fits most apps that handle sensitive data, and Level 3 is for high-value applications (Aegis Level 5).
