# Browser-side defenses: CSRF, CORS, cookies, headers, CSP

## CSRF

- Apps with cookie-based sessions need CSRF protection on every state-changing request (POST, PUT, PATCH, DELETE): the framework's token (Laravel `@csrf`, on by default for `web` routes) plus `SameSite=Lax` cookies.
- Never change state with GET. `GET /orders/5/delete` can be triggered by an image tag on another site.
- Exempt only routes that can't carry a token and verify requests another way, such as payment or WhatsApp webhooks that check signatures.
- Same-site SPAs using cookie auth (Laravel Sanctum SPA mode, Inertia): request `/sanctum/csrf-cookie` first; axios then sends `X-XSRF-TOKEN` automatically.
- Next.js Server Actions compare the Origin and Host headers for you. Route Handlers that rely on cookies need their own check (verify `Origin`, or use a token).
- APIs authenticated only by an `Authorization: Bearer` header aren't exposed to CSRF, but the token is then readable by JavaScript, which makes XSS more dangerous.

## CORS

- CORS controls which other websites' JavaScript may read your responses. It does not protect your server from direct requests.
- Default to no CORS (same origin only). When you need it, allowlist exact origins. Never reflect any incoming `Origin` together with `Access-Control-Allow-Credentials: true`.
- `Access-Control-Allow-Origin: *` is only for public data that needs no credentials.

## Security headers

Send these on every HTML response (from the web server, a middleware, or framework config). Ready-made versions: `assets/nginx/security.conf`, `assets/laravel/SecurityHeaders.php`, and `assets/nextjs/next.config.security.mjs`.

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: (see below)
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
```

- Tune `Permissions-Policy` to what the site really uses. A QR-ordering page that scans codes needs `camera=(self)`.
- Use `SAMEORIGIN` (or CSP `frame-ancestors 'self'`) if the site embeds its own pages, and `DENY` (`frame-ancestors 'none'`) otherwise.
- Add `preload` to HSTS only once every subdomain serves HTTPS. It is hard to undo.
- Hide version banners: `expose_php = Off` in PHP, `server_tokens off;` in Nginx, `poweredByHeader: false` in Next.js.
- Skip `X-XSS-Protection`; it is deprecated. If a scanner insists, set it to `0`.

## Content Security Policy

A CSP limits where scripts can come from, so an XSS bug becomes much harder to exploit.

- Roll it out as `Content-Security-Policy-Report-Only` first, watch the browser console and reports, then enforce.
- The strongest option is a nonce-based strict policy:

```
Content-Security-Policy: script-src 'nonce-{random-per-request}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
```

- A simpler allowlist policy for small sites:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests
```

  Then add the exact third-party hosts you use: payment SDKs, analytics, your Supabase URL and `wss://` websocket URLs in `connect-src`, and so on.
- Keep `'unsafe-inline'` and `'unsafe-eval'` out of `script-src`. The standard Alpine.js build needs `'unsafe-eval'`; the `@alpinejs/csp` build doesn't.
- Google Tag Manager and Google Ads tags need nonces and several Google domains. GTM can also load any script someone publishes in the container, so limit who can publish: it is effectively a code deployment.
- Laravel with Vite: `Vite::useCspNonce()` adds nonces to Vite's tags. Next.js: generate the nonce in `proxy.ts` (called `middleware.ts` before Next.js 16) following the Next.js CSP guide. Nonces make pages render dynamically.
- Payment popups (Midtrans Snap, Xendit) need their domains in `script-src`, `frame-src`, and `connect-src`. Take the list from the provider's docs.

### Production only, and local development

- Send HSTS only in production, over HTTPS. Browsers remember it, so if `https://localhost` or a local `.test` site sends it once, the browser forces HTTPS on that host until it expires (in Chrome, clear it at `chrome://net-internals/#hsts`). `assets/laravel/SecurityHeaders.php` skips HSTS in the `local` environment and on plain HTTP.
- During `npm run dev`, Vite serves scripts and its hot-reload websocket from the dev server (Laravel writes its address to `public/hot`, usually port 5173), and a strict CSP blocks them. Keep the CSP report-only locally, or add the dev server to `script-src` and `connect-src` only when the app runs locally. Test the enforced policy on a production build (`npm run build`), because that is what visitors get.
- Next.js in development needs `'unsafe-eval'` for React's debugging tools. `assets/nextjs/proxy.ts` adds it only when `NODE_ENV` is `development`. It must never reach production.

## Cookies

```
Set-Cookie: __Host-session=...; Path=/; Secure; HttpOnly; SameSite=Lax
```

## Third-party scripts and CDNs

- Every script you include runs with full access to the page, including forms and anything typed into them. Keep the list short and trusted.
- Pin CDN files with Subresource Integrity (`integrity="sha384-..." crossorigin="anonymous"`) or host them yourself.

## Verify after deploy

Check the headers with the MDN HTTP Observatory or securityheaders.com, and test a new CSP in report-only mode before enforcing it.
