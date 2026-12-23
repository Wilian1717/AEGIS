# Next.js and Supabase recipe: file and image uploads (Supabase Storage)

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in `stack-nextjs-supabase.md` and the topic guides. Code type-checks against Next.js 16.5, @supabase/ssr 0.12, supabase-js 2.121, zod 4, and stripe 23 (checked 2026-12-23).

Uses the shared helpers in `references/recipes-nextjs-helpers.md` (Supabase clients, `verifySession()`, `requireAdmin()`, rate limits, `safeEqual`). Read that file too if the project doesn't have them yet.

## File or image upload (avatars)

**Steps**
1. Create a private bucket with a size limit and allowed types: in the dashboard, or `supabaseAdmin.storage.createBucket('avatars', { public: false, allowedMimeTypes: ['image/png', 'image/jpeg', 'image/webp'], fileSizeLimit: 2 * 1024 * 1024 })`.
2. Storage denies everything until a policy on `storage.objects` allows it. Let each user write and read only inside their own folder.
3. Upload from the browser with the user's session under a random name. Server Actions have a 1 MB body limit by default, and the bucket enforces the type and size anyway.
4. Save the path through a Server Action that checks the path is in the user's folder.
5. Show the image with a short-lived signed URL. Never allow SVG.

**Key code**

```sql
create policy "Users upload to their own avatar folder"
on storage.objects for insert to authenticated
with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.jwt()->>'sub'));

create policy "Users read their own avatar folder"
on storage.objects for select to authenticated
using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.jwt()->>'sub'));

create policy "Users delete from their own avatar folder"
on storage.objects for delete to authenticated
using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.jwt()->>'sub'));
```

```tsx
// app/account/avatar-upload.tsx
'use client'
import { createClient } from '@/lib/supabase/client'
import { saveAvatar } from './actions'

const TYPES: Record<string, string> = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp' }

export function AvatarUpload({ userId }: { userId: string }) {
  async function onChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    const ext = file ? TYPES[file.type] : undefined
    if (!file || !ext || file.size > 2 * 1024 * 1024) {
      alert('Use a PNG, JPEG, or WebP image up to 2 MB.')   // a hint only: the bucket enforces it
      return
    }
    const path = `${userId}/${crypto.randomUUID()}.${ext}`
    const { error } = await createClient().storage.from('avatars').upload(path, file, { contentType: file.type, upsert: false })
    if (!error) await saveAvatar(path)
  }
  return <input type="file" accept="image/png,image/jpeg,image/webp" onChange={onChange} />
}
```

```ts
// app/account/actions.ts
'use server'
import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'
import { verifySession } from '@/lib/dal'

export async function saveAvatar(path: string) {
  const { userId } = await verifySession()
  const allowed = new RegExp(`^${userId}/[0-9a-f-]{36}\\.(png|jpg|webp)$`)
  if (!allowed.test(path)) throw new Error('Invalid file path')

  const supabase = await createClient()   // the user's session, so the profiles RLS policy applies too
  const { error } = await supabase.from('profiles').update({ avatar_path: path }).eq('id', userId)
  if (error) throw new Error('Could not save the avatar')
  revalidatePath('/account')
}

export async function avatarUrl(path: string) {
  const supabase = await createClient()
  const { data } = await supabase.storage.from('avatars').createSignedUrl(path, 60 * 60)
  return data?.signedUrl ?? null
}
```

**Tests**
- Logged in as user A, uploading to `userB-id/x.png` fails, and so does reading user B's file.
- An `.svg`, an `.html` renamed to `.png` with `text/html` type, and a 3 MB file are all refused by the bucket.
- `saveAvatar('../other/x.png')` and a path in another user's folder throw.

**Security notes to end with:** private bucket with a 2 MB limit and image types only (no SVG), storage policies limit each user to their own folder, random file names, path checked again on the server, images served by signed URLs that expire. Open: re-encoding images (for example in an Edge Function) to strip metadata.
