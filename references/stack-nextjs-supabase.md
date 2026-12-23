# Next.js, React, and Supabase

Check versions in `package.json`. Next.js 16 renamed `middleware.ts` to `proxy.ts` (same job, now on the Node.js runtime). The rules below apply to both names.

Ready-made: `assets/nextjs/next.config.security.mjs` (headers and image hosts), `assets/nextjs/proxy.ts` (per-request CSP nonce), and `assets/supabase/security-checks.sql` (RLS and function checks to run in the SQL editor).

## Where auth checks must live

- `proxy.ts` (or `middleware.ts`) is for redirects and refreshing the session. It must not be the only guard: middleware-only auth has been bypassed before (CVE-2025-29927). Re-check authentication and authorization inside every Server Action, Route Handler, and server function that reads private data. A small data access layer (`verifySession()`, `requirePermission()`) makes the checks hard to forget. If the project has no `proxy.ts` refreshing the Supabase session, add the one in `references/recipes-nextjs-helpers.md`; without it, users get logged out when the access token expires.
- Server Actions are public HTTP endpoints. Anyone can call them with any arguments, including ones your UI never sends. Validate input with zod and authorize inside each action.
- Everything a Server Component passes to a Client Component is serialized into the page. Pass only the fields the UI needs, never whole database rows, tokens, or secrets. Add `import 'server-only'` to modules that handle secrets so they can't end up in client code.
- `NEXT_PUBLIC_*` variables that code uses are baked into the browser bundle. Never give one a secret-sounding name (PASS, SECRET, TOKEN, PRIVATE): one line of client code publishes it. If an old commit ever used such a variable in browser code, treat the value as leaked even if today's code doesn't: rotate it, remove it from env files, and delete old deployments, which can keep serving the old bundle. The scan checks git history for this.
- Keep Next.js and React on patched versions. React2Shell (CVE-2025-55182, Next.js CVE-2025-66478) was unauthenticated remote code execution in React Server Components, fixed only by upgrading: 16.0.7 for Next.js 16.0.x (3 December 2025). Later fixes followed for denial of service and source code exposure (16.0.10, 11 December 2025) and another denial of service (CVE-2026-23864, 16.0.11, 26 January 2026). More fixes shipped through 2026, several for remote code execution, and only the newest 16.x and 15.x versions get them: as of 15 December 2026 that is 16.5.2 and 15.5.31 (checked 2026-12-23). So a version that is safe from React2Shell can still need an upgrade. `scripts/aegis_scan.py` flags a Next.js version below the last security release; still check nextjs.org/blog for anything newer.

## Supabase

- Enable Row Level Security on every table in exposed schemas (normally `public`). The anon or publishable key ships to every browser, so RLS is the only thing standing between that key and your data. A table without RLS can be read and written by anyone who has your project URL.
- Write one policy per operation, scoped `to authenticated` where it fits, and use `(select auth.uid())`; the `select` wrapper lets Postgres evaluate it once per query instead of once per row. In update policies, `using` decides which rows a user may change and `with check` decides what a changed row may become. When `with check` is left out, Postgres reuses the `using` expression for both, so the real danger is a `with check` that is looser than `using`, such as `with check (true)`. Write both explicitly so the intent is clear.

  ```sql
  alter table orders enable row level security;

  create policy "members read their restaurant's orders"
  on orders for select to authenticated
  using (
    restaurant_id in (
      select restaurant_id from memberships
      where user_id = (select auth.uid())
    )
  );
  ```

  Index the columns your policies filter on.
- Never base authorization on `user_metadata` (`raw_user_meta_data`), because users can edit it themselves. Use `app_metadata`, which only the server can set, or your own roles table.
- The `service_role` or secret key bypasses RLS. Use it only in trusted server code, never in a `NEXT_PUBLIC_` variable, client code, or a mobile app, and do your own authorization wherever you use it.
- On the server, verify the user with `supabase.auth.getClaims()` (checks the JWT signature) or `supabase.auth.getUser()` (asks the Auth server, so it also catches revoked sessions; prefer it for sensitive actions). Never trust `getSession()` in server code: it reads the cookie without verifying it.
- Views bypass RLS by default, so create them `with (security_invoker = true)`. `security definer` functions bypass RLS too: keep them out of exposed schemas where possible, set `search_path = ''`, check permissions inside, and revoke `execute` from `anon` and `public` when those roles shouldn't call them. Supabase lets `anon` run new functions in `public` unless you revoke it.
- Don't build an admin area on a shared password checked by an RPC (`admin_check(p_pass text)`). Anyone with the public anon key can call it as often as they like, and RPC calls have no built-in rate limit. Use a real Supabase login, put the admin role in `app_metadata`, check it inside functions and policies with `auth.jwt() -> 'app_metadata' ->> 'role'`, and grant `execute` to `authenticated` only.
- An admin page that counts rows from the browser (`select('*', { count: 'exact', head: true })`) shows 0, or only the admin's own rows, once RLS is right. Don't "fix" that by opening the table. Count in an admin-only definer function (role check inside, revoked from `anon`) or in server code.
- Storage: private buckets, policies on `storage.objects`, and MIME type and size limits per bucket.
- Realtime: Postgres Changes respects RLS. For Broadcast and Presence, use private channels with Realtime Authorization policies.
- Auth settings: email confirmation on, an exact redirect URL allowlist, CAPTCHA on signup and login when abuse shows up, MFA for admins, leaked-password protection if your plan includes it, and sensible rate limits. Set the minimum password length there too: a length check in a client component is only a hint, because anyone can call Supabase Auth directly.
- Test what logged-out visitors can read. `scripts/aegis_probe.py` with `--supabase-url`, `--anon-key`, and `--tables-from .` sends one HEAD request per table with `Prefer: count=exact`, so only a row count comes back. It can't test one user reading another user's rows: for that, run `assets/supabase/security-checks.sql` and try the app with a second test account.
- Edge Functions: keep JWT verification on unless the function verifies requests itself (webhooks), and restrict CORS.
- Before launch, run the Security Advisor in the Supabase dashboard and fix its warnings.

## React

- Use `dangerouslySetInnerHTML` only with DOMPurify output.
- Check the scheme of user-supplied URLs before using them in `href` or `src`.
- Let `@supabase/ssr` keep auth in cookies instead of hand-rolling tokens in localStorage.

## Next.js config

- Set security headers through `headers()` in `next.config` or in `proxy.ts`, and build a nonce-based CSP following the Next.js CSP guide (it makes pages render dynamically). Set `poweredByHeader: false`.
- `images.remotePatterns`: list exact hosts. A wildcard turns the image optimizer into a proxy for any URL, which costs money and opens SSRF-style abuse.
- Server Actions: keep the default body size limit unless uploads need more, and set `serverActions.allowedOrigins` only for proxies you know.
- Rate limiting: in-memory counters don't work across serverless instances, so use Redis (`@upstash/ratelimit`) or the hosting platform's firewall rules.

## Danger patterns to search for

```
dangerouslySetInnerHTML   eval(   new Function(   child_process   exec(
NEXT_PUBLIC_ names containing SECRET, PASS, TOKEN, SERVICE, or PRIVATE   (also in git log -G)
service_role   SUPABASE_SERVICE_ROLE_KEY   (used anywhere near client code?)
p_pass text   grant execute ... to anon   (password checks anyone can call?)
count: 'exact', head: true   (in admin pages?)
getSession(   (in server code)
'use server'   (does each action validate and authorize?)
user_metadata   (used in policies or permission checks?)
security definer   create view   (RLS bypass?)
hostname: '**'   (in images.remotePatterns)
localStorage.setItem(   (storing tokens?)
```

List tables that still have RLS turned off:

```sql
select tablename from pg_tables where schemaname = 'public' and not rowsecurity;
```
