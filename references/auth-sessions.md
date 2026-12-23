# Authentication and sessions

Contents: passwords, login protection, sessions and cookies, tokens, password reset, OAuth, PINs and OTPs, MFA, checklist.

## Passwords

- Hash with the framework's hasher. Argon2id is preferred; bcrypt with cost 10 or higher is fine (Laravel defaults to 12). Never MD5, SHA-1, plain SHA-256, reversible encryption, or plaintext. Laravel: `Hash::make()`. Supabase Auth hashes for you.
- bcrypt only uses the first 72 bytes of a password; Argon2id has no such limit.
- Length rules (NIST SP 800-63B-4): at least 15 characters when the password is the only factor, at least 8 when it is combined with MFA. OWASP ASVS 5.0 requires at least 8 and strongly recommends 15. Allow at least 64 characters, spaces, and Unicode, and never silently truncate.
- No composition rules ("must contain a symbol") and no forced periodic changes. Force a change only when there is evidence of compromise.
- Enforce the rules on the server. A check in the browser form is only a hint, because anyone can call the signup or password API directly. With Supabase Auth, set the minimum length in the Auth settings.
- Block common and breached passwords: Laravel `Password::uncompromised()`, or the Have I Been Pwned range API elsewhere.
- Allow paste so password managers work.

## Login protection

- Answer the same way for an unknown account and a wrong password ("Email or password is incorrect"). When the user doesn't exist, still run a dummy hash check so the response time doesn't reveal it.
- Rate limit by account plus IP and by IP alone, for example 5 attempts per minute per email and IP, with growing delays. Prefer temporary lockouts, backoff, and a CAPTCHA after repeated failures over permanent lockout, which lets attackers lock real users out on purpose.
- Email the user about logins from new devices and about password, email, or MFA changes on accounts that matter (owners, admins, anyone handling money).

## Sessions and cookies

- Session cookie flags: `HttpOnly`, `Secure`, `SameSite=Lax` (`Strict` for admin-only apps), `Path=/`, and no `Domain` unless subdomains need it. Use the `__Host-` name prefix where possible.
- Regenerate the session ID at login and whenever privileges change. This stops session fixation.
- Logout destroys the server-side session, not just the cookie.
- Use an idle timeout and an absolute timeout, shorter for admin and money screens.
- After a password change or reset, end the user's other sessions and revoke their tokens.
- In browser apps, keep session tokens in HttpOnly cookies rather than localStorage. Any XSS bug can read localStorage.

## Tokens (JWT, API tokens, device tokens)

- Verify the signature, `exp`, `iss`, and `aud` on every request. Pin the expected algorithm and reject `alg: none`.
- Keep access tokens short-lived (minutes), and make refresh tokens rotating and revocable. A JWT can't be revoked before it expires unless the server also checks a session or a denylist.
- JWT payloads are encoded, not encrypted. Keep secrets and personal data out of them.
- Store opaque API tokens hashed (SHA-256 is fine for long random tokens), show them once, give them scopes and an expiry, and let users revoke them. Laravel Sanctum stores hashes and supports abilities and expiration.

## Password reset and email verification

- Tokens: at least 128 bits from a cryptographically secure generator (`random_bytes`, `Str::random(64)`, `crypto.randomBytes`), single use, expiring in 15 to 60 minutes, stored hashed. Laravel's password broker already does this.
- Respond the same way whether or not the email exists.
- Build links from the configured app URL, never from the request's `Host` header. Otherwise an attacker can make your app email reset links that point to their own domain.
- After a reset, end other sessions and notify the user.
- Changing the password or email from settings requires the current password, and an email change sends a notice to the old address.

## OAuth and social login

- Use a maintained library (Laravel Socialite, Supabase Auth, Auth.js). Keep `state` and PKCE on, register exact redirect URIs with no wildcards, and never link accounts by an email address the provider hasn't verified.

## PINs and OTPs

- OTP codes: 6 or more digits, valid for about 5 minutes, single use, at most about 5 attempts per code, rate limited per phone or email and per IP, and compared in constant time (`hash_equals`, `crypto.timingSafeEqual`). Throttle sending too: every SMS or WhatsApp message costs money and can be used to spam someone.
- Short staff PINs (4 to 6 digits) are only safe on top of a trusted device session, such as a registered POS terminal with its own token. Never accept a PIN as the only login from the internet.
- Keep PIN sign-in for roles that only take orders and payments. Owner, manager, and admin accounts that can change prices, refunds, stock, or users need a full login with MFA, never a PIN, even on a registered device. Enforce it in code (the PIN endpoint refuses those roles), not only in the docs.
- Prefer "tap your name, then enter your PIN" over PIN-only sign-in. With PIN-only, every guessed PIN belongs to someone, and the system has to reveal when a chosen PIN is already taken.
- Store PINs hashed, lock them after a few failures, and require a manager or a full login to unlock.
- SMS OTP is the weakest second factor (SIM swap). For owners and admins, prefer an authenticator app (TOTP) or passkeys.

## MFA

- Offer TOTP (Laravel Fortify, Supabase MFA) or passkeys. Require MFA for owners, admins, and anyone who can move money, change roles, or export personal data.
- Provide single-use recovery codes, stored hashed or encrypted.
- Rate limit MFA code entry like a login.

## Checklist

- [ ] Framework hasher (Argon2id or bcrypt), length-based rules, breached-password check
- [ ] Same response for unknown and known accounts on login, signup, and reset
- [ ] Rate limits on login, reset, OTP, PIN, and MFA entry
- [ ] Session regenerated on login, destroyed on logout, other sessions ended on password change
- [ ] Cookies `HttpOnly`, `Secure`, `SameSite`
- [ ] Tokens fully verified, short-lived, revocable, stored hashed
- [ ] Reset tokens random, hashed, single-use, expiring; links built from the app URL
- [ ] MFA required for owner and admin accounts
