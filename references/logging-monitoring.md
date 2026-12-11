# Logging, monitoring, and incident response

## Log these security events

Record who (user ID, role), where (IP, device, tenant or branch), what, when, and a request ID:

- Logins (successful and failed), logouts, password and MFA changes, password resets
- Authorization failures (403s), and validation failures at unusual rates
- Role and permission changes, new admin accounts
- Money actions: refunds, voids, discounts, price changes, cash drawer opens, shift and end-of-day closes
- Data exports and bulk deletes
- Webhook signature failures and failed payment verifications

## Never log

Passwords, PINs, OTP codes, session IDs, tokens, API keys, full card numbers, full request bodies from auth or payment endpoints, or more personal data than you need. Mask values where useful, for example a phone number as `0812****789`.

## Protect the logs

- Logs are never web-accessible, access is restricted, and there is a retention period.
- Audit records for money and admin actions are append-only for the app (no update or delete), so an insider can't erase their tracks. `spatie/laravel-activitylog` works for this if you also block edits to its table (setup: `assets/laravel/activitylog-setup.md`).
- Error trackers such as Sentry: scrub personal data and secrets before events are sent.

## Alert on

Spikes in failed logins, 403s, 429s, and 5xx errors; a new admin account; webhook verification failures; unusual export volume; failed backups; a nearly full disk; certificates close to expiry.

## Incident response (write it down before you need it)

A fill-in plan with roles, contacts, and the UU PDP notice is in `assets/incident-response.md`. The short version:

1. Contain: revoke sessions and tokens, rotate exposed keys, disable compromised accounts, and take the affected feature offline if needed.
2. Preserve evidence: copy logs before they rotate away.
3. Fix the root cause, and check for the same bug elsewhere.
4. Notify affected users and clients. Under Indonesia's PDP law (UU No. 27 of 2022, Article 46), a personal data breach must be reported in writing to the affected people and the data protection authority within 3 x 24 hours.
5. Review afterwards and add a test or check so it can't happen again.
