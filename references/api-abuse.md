# APIs, webhooks, bots, and rate limiting

## Validate at the boundary

- Validate every input with a schema: Laravel Form Requests or `$request->validate()`, zod or valibot in TypeScript. Check type, length, range, format, and allowed values, and reject unknown fields.
- Cap sizes: string and array lengths, page size (for example `per_page` up to 100), JSON body size, nesting depth, and items per order.
- Check that every ID the client sends exists: Laravel `'product_id' => 'required|integer|exists:products,id'`, or in TypeScript a zod `.refine()` with an async database lookup (then validate with `parseAsync`). Otherwise a made-up ID gets stored, or crashes the request later. `exists` only proves the row is there, so still check that this user may use it (`access-control.md`).
- Return only what the client needs, using API Resources or explicit column lists. Never return password hashes, tokens, internal notes, cost prices, or other users' data. Watch for `return $user` or `toArray()` dumping every column; use `$hidden` and resources.

## Rate limiting

- Must-haves: login, signup, password reset, OTP and PIN entry, MFA codes, contact and booking forms, search, uploads, exports, and every endpoint that sends email, SMS, or WhatsApp or calls a paid API, since each request there costs you money.
- Key limits by user ID when logged in, otherwise by IP. For auth endpoints, also key by the email or phone number being tried. Respond with 429 and a `Retry-After` header.
- Laravel: `RateLimiter::for()` with the `throttle:` middleware. Next.js on serverless: in-memory counters don't work across instances, so use Redis (`@upstash/ratelimit`) or the platform's firewall rules.
- Behind Cloudflare, a load balancer, or Docker networking, configure trusted proxies so the app sees the real client IP, and trust forwarding headers only from those proxies. Otherwise every user shares one IP, or attackers spoof `X-Forwarded-For` to dodge limits.
- An IP limit only works when the IP is real. Laravel's `trustProxies(at: '*')` with no proxy or CDN in front lets any visitor send a fake `X-Forwarded-For` and skip every IP limit. Remove it, or list the CDN's IP ranges (`config-deploy.md`). The probe reports whether a CDN is in front.

### Default rate limits

Start with these and adjust once real traffic shows what normal looks like. A real Laravel site audited in December 2026 already used the login, contact form, and search numbers, so they work in practice.

| Endpoint | Starting limit | Why this number |
|---|---|---|
| Login | 5 attempts per 15 minutes per account and IP | A person who forgot a password rarely needs more than 5 tries. Keying by account and IP stops guessing one account without locking out its owner from elsewhere. |
| Password reset request | 3 per hour per account | Each request sends an email, and more than 3 is almost always a bot or someone flooding a victim's inbox. |
| OTP send | 3 per 10 minutes per phone, max 5 attempts per code | Every SMS or WhatsApp message costs money. 5 guesses at a 6-digit code leave a 1 in 200,000 chance. |
| Contact or inquiry form | 3 per hour per IP | A real visitor sends one message. This stops floods without blocking a shared office IP. |
| Search | 20 per minute per IP, autocomplete 60 per minute | Search hits the database on every request. Autocomplete fires on each keystroke, so it needs more room. |
| Uploads | 20 per hour per user | Uploads use disk and processing time, and are a common way to fill storage. |
| Exports | 5 per hour per user | Exports are heavy and can copy the whole customer list in one go. |
| AI calls | A per-user per-minute limit plus a daily token cap | Each call costs money, and a loop or a bot can spend a month's budget in an hour. |

Laravel (limits go in the `boot` method of `AppServiceProvider`, checked against the Laravel 13 docs). Note that `Limit::perMinutes()` takes the minutes first, then the attempts:

```php
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;

RateLimiter::for('login', function (Request $request) {
    $email = Str::lower((string) $request->input('email'));

    return [
        Limit::perMinutes(15, 5)->by('login:'.$email.'|'.$request->ip()),
        // Also stop one IP from trying many different accounts.
        Limit::perMinutes(15, 30)->by('login-ip:'.$request->ip()),
    ];
});

RateLimiter::for('contact', fn (Request $request) => Limit::perHour(3)->by('contact:'.$request->ip()));

// routes/web.php: put the limit on the POST route only, so viewing the form is never blocked.
Route::post('/contact', [ContactController::class, 'send'])->middleware('throttle:contact');
```

When several limits share a key, give each its own prefix (`login:`, `login-ip:`), or they count against each other.

## Bots and spam

- Signup, contact, and booking forms: a honeypot field, a minimum fill time, and a CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA) once abuse shows up. Always verify the CAPTCHA token on the server.
- Make the honeypot return a fake success and throw the message away, so bots learn nothing. Check it before validation, because a validation error tells the bot something is wrong. Hide the field with CSS, not `type="hidden"`, which bots skip:

```blade
<div class="hidden" aria-hidden="true">
    <label for="website">Leave this field empty</label>
    <input type="text" id="website" name="website" tabindex="-1" autocomplete="off">
</div>
```

```php
public function send(Request $request)
{
    // Bots fill every field. Answer exactly like a real send, and store or email nothing.
    if ($request->filled('website')) {
        Log::info('Contact form honeypot hit', ['ip' => $request->ip()]);

        return back()->with('status', 'Thanks, we will reply soon.');
    }

    $data = $request->validate([/* ... */]);
    // store the inquiry and email the team ...

    return back()->with('status', 'Thanks, we will reply soon.');
}
```

  The same idea works in a Next.js Server Action: return the normal success result early when the hidden field has a value. The rate limit still counts the bot's request, because the throttle runs before the controller.
- Prevent account enumeration: signup, login, and reset respond the same way whether or not the email or phone exists.
- Run expensive actions (reports, exports, AI calls) in the background with per-user quotas.

## Webhooks (payments, WhatsApp, marketplaces)

For each payment provider's signature (Stripe, PayPal, Adyen, Razorpay, Midtrans, Xendit), see `references/payments-webhooks.md`.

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
