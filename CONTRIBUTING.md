# Contributing to Aegis

Thanks for helping. Aegis makes Claude build websites with security built in, so every change should make the sites it helps build safer, or make Aegis easier to trust.

## Ways to help

- **Aegis missed a problem.** Open a "Missed a problem" issue. Describe the pattern in made-up code.
- **Aegis flagged safe code.** Open a "False alarm" issue with the rule name from the report and a small made-up example.
- **Your stack isn't covered.** Open a "New stack" issue, or send a pull request with a guide or scanner rules.
- **A fact is out of date** (a version, a CVE, a law): open an issue with the official source.

Never paste real secrets, client code, customer data, or the names of sites you audited. A short made-up example that shows the same pattern is always enough.

A security problem in Aegis itself (for example the probe sending something it shouldn't) goes through private reporting, not a public issue. See [SECURITY.md](SECURITY.md).

## Rules for every change

1. **No em dashes** (the long dash) anywhere. Use commas, colons, or periods. `tests/check_skill.py` checks it.
2. **Plain, simple English.** Short sentences. Explain why something matters instead of writing MUST in capitals.
3. **Scripts use Python 3.8+ and the standard library only**, print ASCII only, and work on Windows, macOS, and Linux. No network calls except the probe and `--audit`.
4. **Never weaken safety.** The probe stays read-only and polite (about 40 requests, no attack payloads, no logins) and keeps the `--authorized` gate. Aegis helps people defend sites they own. It never builds exploits.
5. **Check facts against an official source** before adding anything with a version, CVE, date, or law, and write the date you checked it.
6. **Every path named in SKILL.md or a reference must exist**, and every file in `references/` must be listed in the SKILL.md reference map.
7. **Templates in `assets/` must still pass their checks** (for example `php -l`, `tsc`, `docker compose config`) after you change them.

## Run the tests

From the repo root:

```
python tests/check_skill.py    # frontmatter, links, reference map, em dashes, token sizes
python tests/run_tests.py      # scan and probe results against tests/expected/
```

`run_tests.py` builds the test projects in `tests/fixtures/` and starts small local test servers on ports 8801 and 8802 by itself.

If your change moves the scan or probe results on purpose, run `python tests/run_tests.py --update` and explain in the pull request which findings changed and why. A new rule should come with a test project line that triggers it and, when possible, one that shouldn't.

GitHub Actions runs both checks on Windows, macOS, and Linux, with Python 3.8 and the newest Python, on every push and pull request.

## Pull requests

- One topic per pull request.
- Add a line to `CHANGELOG.md` under "Unreleased".
- Fill in the checklist in the pull request template.
