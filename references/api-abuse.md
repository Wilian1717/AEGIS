# APIs, webhooks, bots, and rate limiting

## Validate at the boundary

- Validate every input with a schema: Laravel Form Requests or `$request->validate()`, zod or valibot in TypeScript. Check type, length, range, format, and allowed values, and reject unknown fields.
- Cap sizes: string and array lengths, page size (for example `per_page` up to 100), JSON body size, nesting depth, and items per order.
- Return only what the client needs, using API Resources or explicit column lists. Never return password hashes, tokens, internal notes, cost prices, or other users' data. Watch for `return $user` or `toArray()` dumping every column; use `$hidden` and resources.

## Rate limiting

- Must-haves: login, signup, password reset, OTP and PIN entry, MFA codes, contact and booking forms, search, uploads, exports, and every endpoint that sends email, SMS, or WhatsApp or calls a paid API, since each request there costs you money.
- Key limits by user ID when logged in, otherwise by IP. For auth endpoints, also key by the email or phone number being tried. Respond with 429 and a `Retry-After` header.
- Laravel: `RateLimiter::for()` with the `throttle:` middleware. Next.js on serverless: in-memory counters don't work across instances, so use Redis (`@upstash/ratelimit`) or the platform's firewall rules.
- Behind Cloudflare, a load balancer, or Docker networking, configure trusted proxies so the app sees the real client IP, and trust forwarding headers only from those proxies. Otherwise every user shares one IP, or attackers spoof `X-Forwarded-For` to dodge limits.

## Bots and spam

- Signup, contact, and booking forms: a honeypot field, a minimum fill time, and a CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA) once abuse shows up. Always verify the CAPTCHA token on the server.
- Prevent account enumeration: signup, login, and reset respond the same way whether or not the email or phone exists.
- Run expensive actions (reports, exports, AI calls) in the background with per-user quotas.

## Webhooks (payments, WhatsApp, marketplaces)

- Verify the provider's signature, using a constant-time comparison, before trusting anything in the request. Examples:
  - Midtrans: `signature_key` must equal the SHA-512 of `order_id + status_code + gross_amount + server_key`.
  - Xendit: the `x-callback-token` header must equal your callback verification token.
  - WhatsApp Cloud API: `X-Hub-Signature-256` must equal the HMAC-SHA256 of the raw request body using your app secret.
- Reject stale timestamps when the provider sends them, and make handlers idempotent by storing processed event IDs. Duplicate deliveries are normal.
- For money, confirm with the provider's API (or check amount and order ID against your database) before marking an order paid.
- Exempt webhook routes from CSRF only, and keep every other protection.
- Respond quickly and do the heavy work in a queue.

## Errors and exceptions

- Show clients generic messages ("Something went wrong", "Not found") with a request ID they can quote. No stack traces, SQL, file paths, or library versions.
- Handle exceptions on purpose (OWASP A10:2025, Mishandling of Exceptional Conditions). A failed payment call, a timeout, or a parsing error must leave the system in a safe state, never in "allowed by default".

## API keys for server-to-server access

- At least 32 random bytes, shown once, stored hashed, limited to the permissions needed, revocable, with an expiry and a last-used timestamp. Keep keys out of URLs, since URLs end up in logs.

## GraphQL (if used)

- Depth and complexity limits, pagination limits, authorization in every resolver, and introspection off in production unless the API is public.
