# Next.js and Supabase recipe: contact or inquiry form

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## Contact or inquiry form

**Steps**
1. Create the `inquiries` table with RLS on and no policies, so browsers can't read or write it. If anon could insert, bots would post straight to Supabase and skip your honeypot and limits.
2. In a Server Action: honeypot first (fake success), then the rate limit (3 per hour per IP), then zod validation.
3. Build the Cloudflare Turnstile check now, switched off until its keys are set (the `if` in the action below, and the widget snippet). Turning it on when spam gets through is then a setting, not new code. Always verify the token on the server: the widget alone stops nothing, and a token works once, for 5 minutes. Add `https://challenges.cloudflare.com` to the CSP's `script-src` and `frame-src`.
4. Insert with the server-only admin client, then send the notification email from the server. Put the visitor's address in Reply-To.
5. It's personal data: show a privacy notice (`assets/privacy/contact-form-notice.md`) and set a retention period.

**Key code**

```sql
create table public.inquiries (
  id bigint generated always as identity primary key,
  name text not null check (char_length(name) <= 100),
  email text not null check (char_length(email) <= 255),
  product_id bigint references public.products (id),
  message text not null check (char_length(message) <= 3000),
  created_at timestamptz not null default now()
);
alter table public.inquiries enable row level security;
-- No policies on purpose: only server code with the secret key can insert or read.
```

```ts
// app/contact/actions.ts
'use server'
import { z } from 'zod'
import { supabaseAdmin } from '@/lib/supabase/admin'
import { clientIp, limits } from '@/lib/rate-limit'

const inquiry = z.object({
  name: z.string().trim().min(1).max(100),
  email: z.string().trim().email().max(255),
  productId: z.coerce.number().int().positive().optional(),
  message: z.string().trim().min(1).max(3000),
})

export type ContactState = { ok?: boolean; error?: string }
const thanks: ContactState = { ok: true }

export async function sendInquiry(_prev: ContactState, formData: FormData): Promise<ContactState> {
  if (formData.get('website')) return thanks   // honeypot: look successful, keep nothing

  const ip = await clientIp()
  const { success } = await limits.contact.limit(ip)
  if (!success) return { error: 'Too many messages. Please try again later.' }

  const parsed = inquiry.safeParse({
    name: formData.get('name'),
    email: formData.get('email'),
    productId: formData.get('productId') || undefined,
    message: formData.get('message'),
  })
  if (!parsed.success) return { error: 'Please check the form and try again.' }

  if (process.env.TURNSTILE_SECRET_KEY) {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({
        secret: process.env.TURNSTILE_SECRET_KEY,
        response: String(formData.get('cf-turnstile-response') ?? ''),
        remoteip: ip,
      }),
    })
    const check = (await res.json()) as { success?: boolean }
    if (!check.success) return { error: 'Please complete the check and try again.' }
  }

  const { name, email, productId, message } = parsed.data
  // The foreign key rejects a product ID that doesn't exist.
  const { error } = await supabaseAdmin.from('inquiries').insert({ name, email, product_id: productId ?? null, message })
  if (error) return { error: 'Something went wrong. Please try again.' }

  // Send the email to the sales team here with your mail provider: Reply-To set to the visitor, a fixed subject.
  return thanks
}
```

```tsx
// app/contact/turnstile.tsx: render it inside the <form>, so it adds the cf-turnstile-response field
import Script from 'next/script'

export function Turnstile() {
  const siteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY   // the site key is public; the secret stays server-only
  if (!siteKey) return null
  return (
    <>
      <div className="cf-turnstile" data-sitekey={siteKey} />
      <Script src="https://challenges.cloudflare.com/turnstile/v0/api.js" strategy="afterInteractive" />
    </>
  )
}
```

**Tests**
- A filled honeypot returns success and adds no row.
- The 4th message in an hour from one IP is refused.
- With the publishable key, `supabase.from('inquiries').insert(...)` and `.select()` both fail (RLS, no policies).
- An unknown product ID is refused, and a 3,001-character message is refused by zod and by the table check.

**Security notes to end with:** RLS on with no browser access, honeypot with fake success, 3 messages per hour per IP, server-side validation plus database checks, Turnstile verified on the server when enabled, secret key used only in server code, visitor address only in Reply-To. Personal data: privacy notice and retention period (or open). Open: switch Turnstile on (set the two keys) if it isn't on yet.
