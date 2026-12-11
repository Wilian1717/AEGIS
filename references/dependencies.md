# Dependencies and supply chain

Software Supply Chain Failures entered the OWASP Top 10:2025 at #3. One hijacked package can compromise every site that installs it.

- Commit lock files (`composer.lock`, `package-lock.json`, `pnpm-lock.yaml`) and install from them in CI and production (`composer install --no-dev`, `npm ci`).
- Run `composer audit` and `npm audit` (or `pnpm audit`) regularly and in CI. Fix critical and high findings promptly, and read an advisory before deciding to ignore it.
- Fix the packages that ship first. `npm audit --omit=dev` and `composer audit --no-dev` list only what reaches users; the rest are dev tools (linters, test runners) that still run on your machine and in CI. `aegis_scan.py --audit` reports the two groups apart.
- Accepted risks go in `.aegisignore` (rule, path, expiry date, reason), so CI stays green without hiding the risk forever: after the date the finding counts again.
- Turn on Dependabot or Renovate, with a short cooldown before adopting brand-new releases (Renovate `minimumReleaseAge`, Dependabot `cooldown`, pnpm `minimumReleaseAge`). Hijacked versions are usually caught and pulled within hours or days, so waiting a few days avoids most of them.
- Before adding a package, check that it is maintained, widely used, and published by who you think (watch for typosquats), and that it is worth adding at all. A few lines of your own code beat a dependency.
- Be wary of install scripts (`postinstall`). pnpm 10 blocks dependency build scripts unless you allow them; with npm, consider `npm ci --ignore-scripts` and allow only what needs to build.
- Frameworks get critical bugs too. React2Shell (CVE-2025-55182, December 2025) was unauthenticated remote code execution in React Server Components and Next.js, and upgrading was the only full fix. Whenever you touch a project, check that its framework is on a patched, supported version.
- Stay on supported versions of PHP, Node, Laravel, Next.js, and the database. End-of-life versions stop getting security fixes.
- Third-party browser scripts (analytics, chat widgets, ad tags) are dependencies too: keep them few and trusted, pin static ones with SRI, and allow them explicitly in your CSP.
- CI/CD: use least-privilege tokens, pin third-party GitHub Actions to a commit SHA, and never expose secrets to workflows triggered by untrusted pull requests (`pull_request_target`).
- If you ship updates to customer installs, sign your releases or images (for example with cosign), deploy by digest, and verify before applying. A compromised update channel compromises every customer at once.
- From Level 4, generate an SBOM (a list of every component and version) for each release, so you can answer "are we affected?" within minutes when a new vulnerability lands: `npm sbom --sbom-format cyclonedx` for Node, the CycloneDX Composer plugin for PHP, and Syft for container images.

## Checklist

- [ ] Lock files committed; CI and production install from them
- [ ] Audits clean of critical and high findings
- [ ] Automated update PRs with a cooldown
- [ ] Framework and runtime on supported, patched versions
- [ ] Third-party scripts minimal, pinned, and allowed in CSP
