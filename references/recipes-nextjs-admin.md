# Next.js and Supabase recipe: admin CRUD with roles

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## Admin CRUD with roles

**Steps**
1. Store the role in `app_metadata` (only the server can set it): `supabaseAdmin.auth.admin.updateUserById(id, { app_metadata: { role: 'admin' } })`. Never use `user_metadata`, which users can edit.
2. Enforce it twice: in RLS policies, and in every admin Server Action with `requireAdmin()`.
3. Run admin writes with the user's session (not the secret key), so RLS checks them as well.
4. Log who changed what in an audit table.
5. A role change reaches the JWT only when the token refreshes (up to its expiry, one hour by default). For instant removal, also check a roles table, or sign the user out.

**Key code**

```sql
create policy "admins insert products" on public.products for insert to authenticated
with check ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create policy "admins update products" on public.products for update to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
with check ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create policy "admins delete products" on public.products for delete to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
```

```ts
// app/admin/products/actions.ts
'use server'
import { z } from 'zod'
import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'
import { requireAdmin } from '@/lib/dal'

const product = z.object({
  id: z.coerce.number().int().positive(),
  name: z.string().trim().min(1).max(100),
  price: z.coerce.number().int().min(0).max(100_000_000),
  isAvailable: z.coerce.boolean(),
})

export async function updateProduct(formData: FormData) {
  const adminId = await requireAdmin()
  const parsed = product.safeParse(Object.fromEntries(formData))
  if (!parsed.success) throw new Error('Invalid product')

  const { id, name, price, isAvailable } = parsed.data   // only these fields, never the whole form
  const supabase = await createClient()
  const { error } = await supabase.from('products').update({ name, price, is_available: isAvailable }).eq('id', id)
  if (error) throw new Error('Could not save')

  await supabase.from('audit_log').insert({ actor_id: adminId, action: 'product.update', target_id: id })
  revalidatePath('/admin/products')
}
```

**Tests**
- As a normal user, every admin Server Action redirects or throws, and direct calls with the publishable key (`supabase.from('products').update(...)`) change no rows.
- A user who sets `role: 'admin'` in their own `user_metadata` gains nothing.
- Run `assets/supabase/security-checks.sql` to list tables without RLS and risky functions.

**Security notes to end with:** role in `app_metadata`, checked in RLS and in every admin action, admin writes run under the user's session so RLS applies, only validated fields saved, changes logged. Open: MFA for admins, and instant role removal if the one-hour token window matters.
