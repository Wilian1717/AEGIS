# Next.js and Supabase recipe: sign up, log in, and password reset

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## Sign up and log in (Supabase Auth)

**Steps**
1. In the Supabase dashboard: email confirmation on, minimum password length 15 (8 with MFA), leaked-password protection if your plan has it, exact redirect URLs, CAPTCHA once abuse shows up, and sensible auth rate limits.
2. Validate in a Server Action with zod, using the same minimum as the dashboard. The browser check is only a hint.
3. Rate limit: login 5 per 15 minutes per email and IP, signup 10 per hour per IP.
4. Give one error message for every failed login, and one success message for every signup.
5. Read the user on the server with `getClaims()` (in `verifySession()`), never `getSession()`.

**Key code**

```ts
// app/(auth)/actions.ts
'use server'
import { z } from 'zod'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { clientIp, limits } from '@/lib/rate-limit'

const credentials = z.object({
  email: z.string().trim().toLowerCase().email().max(255),
  password: z.string().min(15).max(128),
})

export type AuthState = { error?: string; message?: string }

export async function signUp(_prev: AuthState, formData: FormData): Promise<AuthState> {
  const parsed = credentials.safeParse({ email: formData.get('email'), password: formData.get('password') })
  if (!parsed.success) return { error: 'Use a valid email and a password of at least 15 characters.' }

  const { success } = await limits.signup.limit(await clientIp())
  if (!success) return { error: 'Too many attempts. Please try again later.' }

  const supabase = await createClient()
  await supabase.auth.signUp({
    ...parsed.data,
    options: { emailRedirectTo: `${process.env.NEXT_PUBLIC_SITE_URL}/auth/confirm` },
  })
  // The same answer whether the email is new or already registered.
  return { message: 'Check your email to confirm your account.' }
}

export async function logIn(_prev: AuthState, formData: FormData): Promise<AuthState> {
  const parsed = credentials.safeParse({ email: formData.get('email'), password: formData.get('password') })
  if (!parsed.success) return { error: 'These details do not match our records.' }

  const { success } = await limits.login.limit(`${parsed.data.email}|${await clientIp()}`)
  if (!success) return { error: 'Too many attempts. Please wait 15 minutes.' }

  const supabase = await createClient()
  const { error } = await supabase.auth.signInWithPassword(parsed.data)
  if (error) return { error: 'These details do not match our records.' }

  redirect('/dashboard')
}

export async function logOut() {
  const supabase = await createClient()
  await supabase.auth.signOut()
  redirect('/login')
}
```

Use the actions with `useActionState` in a client form. Protected pages and actions start with `await verifySession()`.

**Tests**
- Wrong password and unknown email return the same message; the 6th login try in 15 minutes is refused.
- A 14-character password is refused by the action and by Supabase itself (call `supabase.auth.signUp` directly with the publishable key: the dashboard minimum must reject it).
- A protected page opened without a session redirects to `/login`, and its Server Action called directly (for example from `curl` with the action ID) refuses too.

**Security notes to end with:** Supabase Auth hashes passwords and manages sessions in HttpOnly cookies through @supabase/ssr; minimum length enforced on the server and in Supabase; one login error message; login and signup rate limited in the app and by Supabase's own auth limits; sessions verified with `getClaims()`. Open: CAPTCHA, and MFA for admins.

## Password reset

**Steps**
1. Ask Supabase to send the email, and always answer "If that email has an account, we sent a link".
2. Point the recovery email template at your confirm route (PKCE flow): `{{ .SiteURL }}/auth/confirm?token_hash={{ .TokenHash }}&type=recovery&next=/account/update-password`.
3. The confirm route verifies the token with `verifyOtp` and redirects only to a same-site path.
4. The update page requires the session the link created, sets the new password, then signs out the user's other sessions.

**Key code**

```ts
// app/(auth)/reset-actions.ts
'use server'
import { z } from 'zod'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { verifySession } from '@/lib/dal'
import { clientIp, limits } from '@/lib/rate-limit'

export async function requestReset(_prev: { message?: string }, formData: FormData) {
  const email = z.string().trim().toLowerCase().email().max(255).safeParse(formData.get('email'))
  const message = 'If that email has an account, we sent a reset link.'
  if (!email.success) return { message }

  const { success } = await limits.reset.limit(`${email.data}|${await clientIp()}`)
  if (success) {
    const supabase = await createClient()
    await supabase.auth.resetPasswordForEmail(email.data)   // the redirect lives in the email template
  }
  return { message }   // the same answer every time, even when limited
}

export async function updatePassword(_prev: { error?: string }, formData: FormData) {
  await verifySession()
  const password = z.string().min(15).max(128).safeParse(formData.get('password'))
  if (!password.success) return { error: 'Use at least 15 characters.' }

  const supabase = await createClient()
  const { error } = await supabase.auth.updateUser({ password: password.data })
  if (error) return { error: 'Could not update the password. Request a new link.' }

  await supabase.auth.signOut({ scope: 'others' })   // end every other session
  redirect('/dashboard')
}
```

```ts
// app/auth/confirm/route.ts
import { type EmailOtpType } from '@supabase/supabase-js'
import { type NextRequest, NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { safeNextPath } from '@/lib/safe'

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl
  const tokenHash = searchParams.get('token_hash')
  const type = searchParams.get('type') as EmailOtpType | null
  const next = safeNextPath(searchParams.get('next'))

  if (tokenHash && type) {
    const supabase = await createClient()
    const { error } = await supabase.auth.verifyOtp({ type, token_hash: tokenHash })
    if (!error) return NextResponse.redirect(new URL(next, request.url))
  }
  return NextResponse.redirect(new URL('/auth/error', request.url))
}
```

**Tests**

```ts
// lib/safe.test.ts (Vitest)
import { describe, expect, it } from 'vitest'
import { safeNextPath } from './safe'

describe('safeNextPath', () => {
  it('keeps same-site paths', () => expect(safeNextPath('/account/update-password')).toBe('/account/update-password'))
  it('blocks other sites', () => {
    expect(safeNextPath('https://evil.example')).toBe('/')
    expect(safeNextPath('//evil.example')).toBe('/')
    expect(safeNextPath('/\\evil.example')).toBe('/')
  })
})
```

Also check by hand: a known and an unknown email get the same message, a used or expired link lands on `/auth/error`, and after a reset another browser that was logged in is logged out.

**Security notes to end with:** one answer for known and unknown emails, reset requests limited per email and IP (plus Supabase's email limits), token verified on the server, redirect limited to same-site paths, new password checked on the server, other sessions ended. Open: an email telling the user their password changed.
