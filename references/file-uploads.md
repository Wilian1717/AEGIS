# File uploads and downloads

## Accepting uploads

- Allowlist file types by checking both the content (server-detected MIME type) and the extension. Don't trust the browser's `Content-Type` or the filename.
- Laravel: `'photo' => ['required', 'file', 'mimes:jpg,jpeg,png,webp', 'max:5120']`, where `max` is in kilobytes and `mimes` checks the detected type, not just the name. For images add `'dimensions:max_width=4000,max_height=4000'`.
- Limit size at every layer: the web server (Nginx `client_max_body_size`), PHP (`upload_max_filesize`, `post_max_size`), app validation, and in Next.js the Server Actions `bodySizeLimit` (1 MB by default).
- Generate the stored filename yourself (a UUID plus an extension from your allowlist). Keep the original name only as escaped display text.
- Store uploads outside the public web root or in a private bucket (S3, Cloudflare R2, Supabase Storage). Serve them through a route that checks authorization, or through short-lived signed URLs.
- Make sure upload folders can't execute code. Never place uploads where PHP runs, and refuse `.php`, `.phtml`, `.phar`, `.htaccess`, `.html`, `.svg`, and `.js` unless you handle them deliberately.
- Re-encode images (Intervention Image, sharp, or Spatie Media Library conversions). That strips metadata such as GPS location and breaks most hidden payloads. Cap pixel dimensions to stop decompression bombs.
- SVG files can contain JavaScript. Reject them, sanitize them (`enshrined/svg-sanitize`, or DOMPurify with its SVG profile), or only offer them as downloads.
- ZIP files: check the total uncompressed size and file count (zip bombs), and reject entries containing `../` or absolute paths (zip slip).
- When users share files with other users, scan them (ClamAV or a cloud scanning service).
- Rate limit uploads per user.

## Serving files

- Check on every request that the requester may access this file (owner, tenant, role). IDs in download URLs get guessed.
- Send `X-Content-Type-Options: nosniff`, the correct `Content-Type`, and `Content-Disposition: attachment` for anything that isn't a plain image.
- Never serve user-uploaded HTML, SVG, or JavaScript inline from your main domain. If they must be displayed, use a separate domain or a sandboxed iframe.
- Signed URLs for private documents expire in minutes, not days.

## Framework notes

- Laravel: the `local` disk is private, while the `public` disk is world-readable through `storage:link`, so choose on purpose. `$request->file('receipt')->store('receipts')` generates a random name. Serve private files from a controller that authorizes first and then returns `Storage::download($path)`.
- Spatie Media Library: restrict collections with `acceptsMimeTypes([...])`, set `max_file_size` in its config, still validate the request, and put private files (receipts, ID photos) on a private disk.
- Supabase Storage: keep buckets private, set allowed MIME types and a size limit on each bucket, and write policies on `storage.objects`, for example limiting users to a folder named after their ID: `(storage.foldername(name))[1] = (select auth.uid())::text`.

## Checklist

- [ ] Type checked by content and extension; size capped at every layer
- [ ] Random stored names; private storage; no execution in upload folders
- [ ] Images re-encoded; SVG handled deliberately
- [ ] Downloads authorized per request; risky types served as attachments
