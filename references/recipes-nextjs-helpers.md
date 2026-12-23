# Next.js and Supabase recipes: shared helpers

The helpers every Next.js recipe uses: the user's and the browser's Supabase clients, the `proxy.ts` that keeps sessions fresh, a server-only admin client, a data access layer (`verifySession()`, `requireAdmin()`), rate limits, and small safety helpers with tests. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, and zod 4 (checked 2026-12-23).

Two facts shape every recipe:
- Server Actions and Route Handlers are public endpoints. Validate and authorize inside each one; `proxy.ts` only redirects.
- The Supabase publishable (anon) key is in every browser, so anyone can call your Supabase API directly, skipping your Next.js code. RLS is the real guard, and limits in a Server Action don't stop direct calls to Supabase Auth: turn on Supabase's own auth rate limits and CAPTCHA for that.

## Shared helpers

```ts
// lib/supabase/server.ts: the user's client, for Server Components, Server Actions, and Route Handlers
import { createServerClient } from '@supabase/ssr'
import { cookies } from 'next/headers'

export async function createClient() {
  const cookieStore = await cookies()
  return createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY!,
    {
      cookies: {
        getAll() {
          return cookieStore.getAll()
        },
        setAll(cookiesToSet) {
          try {
            cookiesToSet.forEach(({ name, value, options }) => cookieStore.set(name, value, options))
          } catch {
            // Called from a Server Component: proxy.ts refreshes the session instead.
          }
        },
      },
    },
  )
}
```

```ts
// lib/supabase/client.ts: the browser client
import { createBrowserClient } from '@supabase/ssr'

export function createClient() {
  return createBrowserClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY!)
}
```

Server Components can't write cookies, so without a `proxy.ts` that refreshes the session, users get logged out when their access token expires. If the project has none, add this one; don't just list it as open. It only refreshes and redirects: every page, Server Action, and Route Handler still checks the user itself. To add the CSP nonce from `assets/nextjs/proxy.ts`, set its headers on the `response` this function returns.

```ts
// proxy.ts (project root, or src/): Next.js 16 name for middleware.ts
import { createServerClient } from '@supabase/ssr'
import { NextResponse, type NextRequest } from 'next/server'

export async function proxy(request: NextRequest) {
  let response = NextResponse.next({ request })
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY!,
    {
      cookies: {
        getAll() {
          return request.cookies.getAll()
        },
        setAll(cookiesToSet) {
          cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value))
          response = NextResponse.next({ request })
          cookiesToSet.forEach(({ name, value, options }) => response.cookies.set(name, value, options))
        },
      },
    },
  )
  // Nothing between createServerClient and this call: it refreshes an expired session.
  await supabase.auth.getClaims()
  return response
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)'],
}
```

```ts
// lib/supabase/admin.ts: the secret key skips RLS, so only trusted server code may import this
import 'server-only'
import { createClient } from '@supabase/supabase-js'

export const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SECRET_KEY!, {
  auth: { persistSession: false, autoRefreshToken: false },
})
```

```ts
// lib/dal.ts: one place for "who is this, and may they do it"
import 'server-only'
import { cache } from 'react'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'

export const verifySession = cache(async () => {
  const supabase = await createClient()
  const { data, error } = await supabase.auth.getClaims()   // verifies the JWT; never trust getSession() here
  if (error || !data?.claims) redirect('/login')
  return { userId: data.claims.sub, claims: data.claims }
})

export async function requireAdmin() {
  const { userId, claims } = await verifySession()
  const role = (claims.app_metadata as { role?: string } | undefined)?.role   // app_metadata: only the server can set it
  if (role !== 'admin') redirect('/')
  return userId
}
```

```ts
// lib/rate-limit.ts: numbers from the table in api-abuse.md
import 'server-only'
import { Ratelimit } from '@upstash/ratelimit'
import { Redis } from '@upstash/redis'
import { headers } from 'next/headers'

const redis = Redis.fromEnv()

export const limits = {
  login: new Ratelimit({ redis, prefix: 'login', limiter: Ratelimit.slidingWindow(5, '15 m') }),
  signup: new Ratelimit({ redis, prefix: 'signup', limiter: Ratelimit.slidingWindow(10, '1 h') }),
  reset: new Ratelimit({ redis, prefix: 'reset', limiter: Ratelimit.slidingWindow(3, '1 h') }),
  contact: new Ratelimit({ redis, prefix: 'contact', limiter: Ratelimit.slidingWindow(3, '1 h') }),
  api: new Ratelimit({ redis, prefix: 'api', limiter: Ratelimit.slidingWindow(60, '1 m') }),
}

export async function clientIp() {
  const h = await headers()
  // Trust x-forwarded-for only when your host sets it (Vercel, Cloudflare, or your own proxy).
  return h.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown'
}
```

```ts
// lib/safe.ts: small helpers with unit tests below
import { createHash, timingSafeEqual } from 'node:crypto'

// Only same-site paths. "//evil.com", "/\evil.com", and full URLs would be open redirects.
export function safeNextPath(next: string | null, fallback = '/') {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return fallback
  return next
}

export function safeEqual(a: string, b: string) {
  const x = Buffer.from(a)
  const y = Buffer.from(b)
  return x.length === y.length && timingSafeEqual(x, y)
}

export function sha256(value: string) {
  return createHash('sha256').update(value).digest('hex')
}
```
