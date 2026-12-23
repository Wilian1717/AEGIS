## What this changes

<!-- One topic per pull request. Say what changes and why. -->

## Scan or probe results

<!-- If tests/expected/ changed, list the findings that were added or removed and why. Otherwise write "No change". -->

## Checklist

- [ ] `python tests/check_skill.py` passes
- [ ] `python tests/run_tests.py` passes (or `--update` was run on purpose and the change is explained above)
- [ ] No em dashes, plain English
- [ ] Facts with a version, CVE, date, or law have an official source and the date it was checked
- [ ] Scripts still use only the Python 3.8+ standard library and print ASCII only
- [ ] The probe stays read-only and polite, with the `--authorized` gate
- [ ] No real secrets, client code, customer data, or names of audited sites
- [ ] A line in `CHANGELOG.md` under "Unreleased"
