# Next.js and Supabase recipe: checkout and payment webhooks (Stripe, Midtrans, Xendit)

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## Checkout (Stripe, Midtrans, Xendit)

**Steps**
1. Read prices from the database on the server. Never accept a price or total from the browser.
2. Save the order as `pending` with server code, then create the provider's payment page.
3. The success page only says "we're checking your payment". Only the webhook (next section) marks orders paid.
4. Keep provider secret keys in server-only modules. Add the provider's domains to the CSP.

**Key code**

```ts
// lib/stripe.ts
import 'server-only'
import Stripe from 'stripe'

export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY as string)
```

```ts
// app/checkout/actions.ts
'use server'
import { z } from 'zod'
import { redirect } from 'next/navigation'
import { randomUUID } from 'node:crypto'
import { createClient } from '@/lib/supabase/server'
import { supabaseAdmin } from '@/lib/supabase/admin'
import { verifySession } from '@/lib/dal'
import { stripe } from '@/lib/stripe'

const cart = z.array(z.object({ productId: z.number().int().positive(), qty: z.number().int().min(1).max(99) })).min(1).max(50)

export async function checkout(items: unknown) {
  const { userId } = await verifySession()
  const parsed = cart.safeParse(items)
  if (!parsed.success) throw new Error('Invalid cart')

  const supabase = await createClient()
  const ids = parsed.data.map((i) => i.productId)
  const { data: products } = await supabase.from('products').select('id, name, price').in('id', ids)
  const byId = new Map((products ?? []).map((p) => [p.id as number, p as { id: number; name: string; price: number }]))
  if (byId.size !== new Set(ids).size) throw new Error('Unknown product')

  const total = parsed.data.reduce((sum, i) => sum + byId.get(i.productId)!.price * i.qty, 0)   // whole rupiah
  const number = `ORD-${randomUUID()}`
  const { data: order, error } = await supabaseAdmin
    .from('orders')
    .insert({ number, user_id: userId, items: parsed.data, total, status: 'pending' })
    .select('id')
    .single()
  if (error || !order) throw new Error('Could not create the order')

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ quantity: 1, price_data: { currency: 'idr', unit_amount: total * 100, product_data: { name: `Order ${number}` } } }],
    client_reference_id: String(order.id),
    metadata: { order_number: number },
    success_url: `${process.env.NEXT_PUBLIC_SITE_URL}/orders/${order.id}`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/cart`,
  })
  redirect(session.url!)   // Stripe counts IDR in cents (two decimals), hence total * 100
}
```

```ts
// lib/payments-id.ts: Midtrans Snap and Xendit invoices, both with HTTP Basic auth (secret key, empty password)
import 'server-only'

const basic = (key: string) => 'Basic ' + Buffer.from(`${key}:`).toString('base64')

export async function midtransRedirectUrl(orderNumber: string, total: number) {
  const host = process.env.MIDTRANS_PRODUCTION === 'true' ? 'app.midtrans.com' : 'app.sandbox.midtrans.com'
  const res = await fetch(`https://${host}/snap/v1/transactions`, {
    method: 'POST',
    headers: { Authorization: basic(process.env.MIDTRANS_SERVER_KEY!), 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ transaction_details: { order_id: orderNumber, gross_amount: total } }),
  })
  if (!res.ok) throw new Error('Midtrans error ' + res.status)
  return ((await res.json()) as { redirect_url: string }).redirect_url
}

export async function xenditInvoiceUrl(orderNumber: string, total: number, email: string) {
  const res = await fetch('https://api.xendit.co/v2/invoices', {
    method: 'POST',
    headers: { Authorization: basic(process.env.XENDIT_SECRET_KEY!), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      external_id: orderNumber,
      amount: total,
      payer_email: email,
      description: `Order ${orderNumber}`,
      success_redirect_url: `${process.env.NEXT_PUBLIC_SITE_URL}/orders/${encodeURIComponent(orderNumber)}`,
    }),
  })
  if (!res.ok) throw new Error('Xendit error ' + res.status)
  return ((await res.json()) as { invoice_url: string }).invoice_url
}
```

**Tests**
- Calling `checkout` with an extra `price` or `total` field changes nothing: the stored total comes from `products`.
- An unknown product ID, a quantity of 0, or 51 lines are refused.
- Opening the success URL leaves the order `pending`.
- With the publishable key, a logged-in user can't insert into `orders` or change `status` (no insert or update policy for `authenticated`).

**Security notes to end with:** prices and totals computed on the server, orders created by server code only, paid status set only by the verified webhook, secret keys in server-only modules, provider domains in the CSP. Open: refunds and cancellations with their own permission checks.

## Webhook endpoint (payment notifications)

**Steps**
1. One Route Handler per provider. Read the raw body first: Stripe signs the exact bytes.
2. Verify the signature (constant-time) before trusting anything.
3. Record each event in `webhook_events` with a unique key; a duplicate means it was already handled. Midtrans and Xendit send several notifications per payment (pending, then paid), so the key includes the status.
4. Mark paid with one conditional update that also checks the amount and the current status.
5. Keep webhook paths out of the `proxy.ts` login redirect, and answer 200 quickly.

**Key code**

```sql
create table public.webhook_events (
  provider text not null,
  event_id text not null,
  received_at timestamptz not null default now(),
  primary key (provider, event_id)
);
alter table public.webhook_events enable row level security;   -- no policies: server code only
```

```ts
// lib/webhooks.ts
import 'server-only'
import { createHash } from 'node:crypto'
import { supabaseAdmin } from '@/lib/supabase/admin'
import { safeEqual } from '@/lib/safe'

// Midtrans: SHA-512 of order_id + status_code + gross_amount + key, with the values exactly as sent.
// The current docs call the key the "signature secret key": confirm in your dashboard which key that is.
export function midtransSignatureOk(n: Record<string, string>, key: string) {
  const expected = createHash('sha512').update(`${n.order_id}${n.status_code}${n.gross_amount}${key}`).digest('hex')
  return safeEqual(expected, String(n.signature_key ?? ''))
}

// Returns false when the event was already processed.
export async function firstTime(provider: string, eventId: string) {
  const { error } = await supabaseAdmin.from('webhook_events').insert({ provider, event_id: eventId })
  if (error?.code === '23505') return false   // unique violation: a resend
  if (error) throw error
  return true
}

// One statement: only a pending order with the exact amount becomes paid.
export async function markPaid(orderNumber: string, amount: number) {
  await supabaseAdmin.from('orders')
    .update({ status: 'paid', paid_at: new Date().toISOString() })
    .eq('number', orderNumber).eq('status', 'pending').eq('total', amount)
}
```

```ts
// app/api/webhooks/stripe/route.ts
import { stripe } from '@/lib/stripe'
import { firstTime, markPaid } from '@/lib/webhooks'
import { supabaseAdmin } from '@/lib/supabase/admin'

export async function POST(request: Request) {
  const rawBody = await request.text()
  let event
  try {
    event = stripe.webhooks.constructEvent(rawBody, request.headers.get('stripe-signature') ?? '', process.env.STRIPE_WEBHOOK_SECRET!)
  } catch {
    return new Response('Bad signature', { status: 400 })
  }

  if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
    const session = event.data.object
    if (session.payment_status !== 'unpaid' && (await firstTime('stripe', event.id))) {
      const { data: order } = await supabaseAdmin.from('orders').select('number').eq('id', Number(session.client_reference_id)).single()
      if (order) await markPaid(order.number as string, Math.round((session.amount_total ?? 0) / 100))
    }
  }
  return new Response(null, { status: 200 })
}
```

```ts
// app/api/webhooks/midtrans/route.ts
import { firstTime, markPaid, midtransSignatureOk } from '@/lib/webhooks'

export async function POST(request: Request) {
  const n = (await request.json()) as Record<string, string>
  if (!midtransSignatureOk(n, process.env.MIDTRANS_SERVER_KEY!)) return new Response('Forbidden', { status: 403 })

  const paid = n.transaction_status === 'settlement' || (n.transaction_status === 'capture' && n.fraud_status === 'accept')
  if (paid && (await firstTime('midtrans', `${n.transaction_id}:${n.transaction_status}`))) {
    await markPaid(n.order_id, Math.round(Number(n.gross_amount)))
  }
  return new Response(null, { status: 200 })
}
```

```ts
// app/api/webhooks/xendit/route.ts
import { safeEqual } from '@/lib/safe'
import { firstTime, markPaid } from '@/lib/webhooks'

export async function POST(request: Request) {
  if (!safeEqual(request.headers.get('x-callback-token') ?? '', process.env.XENDIT_CALLBACK_TOKEN!)) {
    return new Response('Forbidden', { status: 403 })
  }
  const n = (await request.json()) as { id: string; external_id: string; status: string; amount: number }
  if ((n.status === 'PAID' || n.status === 'SETTLED') && (await firstTime('xendit', `${n.id}:${n.status}`))) {
    await markPaid(n.external_id, Math.round(n.amount))
  }
  return new Response(null, { status: 200 })
}
```

For extra certainty, confirm with the provider before marking paid: Midtrans has a Get Status API (`/v2/{order_id}/status`), Xendit has `GET https://api.xendit.co/v2/invoices/{id}`, and Stripe lets you retrieve the session.

**Tests**

```ts
// lib/webhooks.test.ts (Vitest; mock the admin client so importing it needs no keys)
import { createHash } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'

vi.mock('server-only', () => ({}))
vi.mock('@/lib/supabase/admin', () => ({ supabaseAdmin: {} }))

const { midtransSignatureOk } = await import('./webhooks')

describe('midtransSignatureOk', () => {
  const n = { order_id: 'ORD-1', status_code: '200', gross_amount: '10000.00', signature_key: '' }
  n.signature_key = createHash('sha512').update('ORD-120010000.00key').digest('hex')

  it('accepts a correct signature', () => expect(midtransSignatureOk(n, 'key')).toBe(true))
  it('rejects a changed amount', () => expect(midtransSignatureOk({ ...n, gross_amount: '1.00' }, 'key')).toBe(false))
})
```

Also check: a resent event changes nothing, a wrong amount leaves the order `pending`, and a bad Stripe signature gets 400.

**Security notes to end with:** signatures verified (constant-time) before any processing, raw body used for Stripe, each event processed once (status included for Midtrans and Xendit), paid set by one conditional update that checks status and amount, tables closed to browsers, webhook paths outside the login redirect. Open: alerts on repeated bad signatures (`logging-monitoring.md`).
