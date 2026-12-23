# Next.js and Supabase recipe: API keys for apps and devices (Route Handlers)

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## API keys for apps and devices (Route Handlers)

**Steps**
1. Generate 32 random bytes, show the key once, and store only its SHA-256 hash with scopes, an expiry, and a revoked flag.
2. The table has RLS on and no policies; only server code reads it.
3. In the Route Handler: read the Bearer key, hash it, look it up, check expiry, revocation, and scope, then rate limit per key.
4. Validate the body, take prices from the database, and scope every query to the key's owner.

**Key code**

```sql
create table public.api_keys (
  id bigint generated always as identity primary key,
  owner_id uuid not null references auth.users (id) on delete cascade,
  name text not null,
  key_hash text not null unique,
  scopes text[] not null default '{}',
  expires_at timestamptz not null,
  revoked_at timestamptz,
  last_used_at timestamptz
);
alter table public.api_keys enable row level security;   -- no policies: server code only
```

```ts
// lib/api-keys.ts
import 'server-only'
import { randomBytes } from 'node:crypto'
import { supabaseAdmin } from '@/lib/supabase/admin'
import { sha256 } from '@/lib/safe'

export async function createApiKey(ownerId: string, name: string, scopes: string[], days = 30) {
  const key = 'pos_' + randomBytes(32).toString('base64url')
  const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString()
  const { error } = await supabaseAdmin.from('api_keys')
    .insert({ owner_id: ownerId, name, key_hash: sha256(key), scopes, expires_at: expiresAt })
  if (error) throw new Error('Could not create the key')
  return key   // show it once; only the hash is stored
}

export async function checkApiKey(authorization: string | null, scope: string) {
  const key = authorization?.match(/^Bearer (\S+)$/)?.[1]
  if (!key) return null
  const { data } = await supabaseAdmin.from('api_keys')
    .select('id, owner_id, scopes, expires_at, revoked_at')
    .eq('key_hash', sha256(key))
    .maybeSingle()
  if (!data || data.revoked_at || new Date(data.expires_at) < new Date() || !data.scopes.includes(scope)) return null
  await supabaseAdmin.from('api_keys').update({ last_used_at: new Date().toISOString() }).eq('id', data.id)
  return { keyId: data.id as number, ownerId: data.owner_id as string }
}
```

```ts
// app/api/orders/route.ts
import { NextResponse } from 'next/server'
import { z } from 'zod'
import { checkApiKey } from '@/lib/api-keys'
import { limits } from '@/lib/rate-limit'
import { supabaseAdmin } from '@/lib/supabase/admin'

const body = z.object({
  items: z.array(z.object({ productId: z.number().int().positive(), qty: z.number().int().min(1).max(999) })).min(1).max(100),
})

export async function POST(request: Request) {
  const auth = await checkApiKey(request.headers.get('authorization'), 'orders:create')
  if (!auth) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { success } = await limits.api.limit(`key:${auth.keyId}`)
  if (!success) return NextResponse.json({ error: 'Too many requests' }, { status: 429, headers: { 'Retry-After': '60' } })

  const parsed = body.safeParse(await request.json().catch(() => null))
  if (!parsed.success) return NextResponse.json({ error: 'Invalid order' }, { status: 422 })

  const ids = parsed.data.items.map((i) => i.productId)
  const { data: products } = await supabaseAdmin.from('products').select('id, price')
    .in('id', ids).eq('owner_id', auth.ownerId)   // only the key owner's products
  const price = new Map((products ?? []).map((p) => [p.id as number, p.price as number]))
  if (price.size !== new Set(ids).size) return NextResponse.json({ error: 'Unknown product' }, { status: 422 })

  const total = parsed.data.items.reduce((sum, i) => sum + price.get(i.productId)! * i.qty, 0)
  const { data: order, error } = await supabaseAdmin.from('orders')
    .insert({ user_id: auth.ownerId, items: parsed.data.items, total, status: 'open' })
    .select('id, total').single()
  if (error) return NextResponse.json({ error: 'Could not create the order' }, { status: 500 })

  return NextResponse.json(order, { status: 201 })
}
```

**Tests**
- No header, a wrong key, an expired key, and a revoked key all get 401; a key without `orders:create` gets 401 too.
- The 61st request in a minute gets 429 with `Retry-After`.
- A product belonging to another owner is refused, and a `total` in the body is ignored.

**Security notes to end with:** keys from 32 random bytes, shown once, stored as SHA-256 hashes, scoped, expiring, revocable, never in URLs; table closed to browsers; per-key rate limit; body validated; prices and products scoped to the owner. Open: an admin page to list and revoke keys.
