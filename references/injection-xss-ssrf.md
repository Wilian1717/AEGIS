# Injection, XSS, SSRF, and unsafe processing

## SQL injection

- Use the ORM or bound parameters. Laravel: Eloquent and the Query Builder; for raw SQL, bindings such as `DB::select('select * from orders where id = ?', [$id])` or `whereRaw('total > ?', [$min])`. Never put input inside the string passed to `DB::raw`, `whereRaw`, `orderByRaw`, `selectRaw`, or `havingRaw`.
- Column names, table names, and sort direction can't be bound. Map them through an allowlist such as `['name', 'price', 'created_at']` and `['asc', 'desc']`.
- In `LIKE` searches, bind the value and escape `%` and `_` if users shouldn't be able to use wildcards.
- Node: use the query builder or numbered placeholders (`$1` with `pg`), never template strings. The Supabase client sends parameterized requests, but don't paste raw user input into PostgREST filter strings like `` .or(`name.ilike.%${q}%`) ``; validate it first or use single-filter methods such as `.ilike('name', ...)`.
- NoSQL databases: reject objects where a string is expected (a login field containing `{"$ne": null}`) by validating types with a schema.

## Command injection

- Avoid the shell. If you must run a program, pass arguments as an array: Laravel `Process::run(['convert', $in, $out])`, Node `execFile` or `spawn` without `shell: true`. Never pass input to `exec`, `shell_exec`, `system`, `passthru`, backticks, or Node's `child_process.exec`.
- Validate file names and arguments against strict patterns even then. An argument that starts with `-` can turn into an option.

## Path traversal

- Don't build file paths from user input. Store files under generated names and look them up by database ID.
- If you must accept a name: take the basename, allowlist its characters, resolve the real path, and confirm it is still inside the allowed folder.

## XSS

- Rely on auto-escaping: Blade `{{ }}`, React `{value}`, Vue `{{ }}`, Alpine `x-text`. The danger list is the raw output features: Blade `{!! !!}`, React `dangerouslySetInnerHTML`, Vue `v-html`, Alpine `x-html`, jQuery `.html()`, `innerHTML`, and `document.write`.
- Rich text (descriptions, reviews, formatted notes): clean it with an allowlist sanitizer. JavaScript: DOMPurify (isomorphic-dompurify on the server). PHP: HTML Purifier (`mews/purifier` for Laravel) or Symfony HtmlSanitizer. Sanitizing at output is safest, because other code paths can write to the same column.
- Markdown: `react-markdown` is safe by default as long as raw HTML stays off (no `rehype-raw` without sanitizing). `marked` output must go through DOMPurify. markdown-it ships with raw HTML disabled (`html: false`); keep it that way.
- Match the escaping to the context:
  - Data into JavaScript: `@json($data)` or `{{ Js::from($data) }}` in Blade, JSON serialization elsewhere. Never `var name = '{{ $name }}'`.
  - Data into Alpine attributes: `x-data="{ name: {{ Js::from($name) }} }"`. Blade's plain `{{ }}` is not enough there, because the browser decodes HTML entities before Alpine evaluates the expression.
  - User-supplied URLs in `href` or `src`: parse them and allow only `https:` (and `http:` if needed). Block `javascript:`, `data:`, and `vbscript:`.
  - Never place user input inside inline event handlers, `<script>` blocks, `style` attributes, or strings that get evaluated as code.
- Stored XSS hurts most in staff and admin screens. Customer names, order notes, addresses, and reviews are shown where privileged sessions live, so escape them there too.
- SVG and HTML uploads can carry scripts (see `file-uploads.md`).
- A Content Security Policy (`browser-defenses.md`) is the safety net, not the fix.

## SSRF (the server fetches a URL that users control)

Common features: importing an image from a URL, link previews, webhooks to customer URLs, rendering a PDF from a URL, "test my endpoint" buttons.

- Allowlist hosts whenever you can.
- Otherwise allow only `http` and `https`, resolve the hostname, and reject private, loopback, and link-local addresses: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 (including the cloud metadata address 169.254.169.254), 0.0.0.0/8, ::1, fc00::/7, fe80::/10. Connect to the IP you checked so DNS rebinding can't swap it, and re-check every redirect or turn redirects off.
- Use short timeouts and a maximum response size, and don't return raw responses or detailed errors to the user.
- On a shop or office network, SSRF can reach printers, routers, and the database host, so be stricter there.

## Server-side document and image tools

- DomPDF and other HTML-to-PDF tools: keep remote loading and inline PHP off (`enable_remote` and `enable_php` in laravel-dompdf's config), set `chroot` to the app's own asset folder, and escape user data in the HTML you render. Older DomPDF versions had remote code execution bugs, so keep it updated.
- Spreadsheet and CSV exports (Laravel Excel, SheetJS): prefix any cell that starts with `=`, `+`, `-`, `@`, a tab, or a carriage return with a single quote. Otherwise a customer name like `=HYPERLINK(...)` becomes a live formula when staff open the file.
- Spreadsheet and CSV imports: validate every row like form input, and cap file size and row count.
- Image processing (Intervention Image, sharp, ImageMagick): cap pixel dimensions and file size, and keep the libraries patched.

## Other injection

- Templates: never render user input as a template or code (`Blade::render($input)`, `eval`, `new Function`).
- Deserialization: never call PHP `unserialize()` on user input; use JSON. The same goes for Python `pickle` and unsafe YAML loaders.
- Email: let the mail library build headers, validate addresses, and keep raw input out of headers.
- Logs: strip newlines from user input before logging so attackers can't forge log lines.
- Open redirects: a `?redirect=` parameter must be a relative path or an allowlisted host.

## Checklist

- [ ] No SQL, shell commands, or templates built from strings with user input
- [ ] Auto-escaping everywhere, and every raw-HTML spot sanitized
- [ ] Data passed into JavaScript and Alpine through JSON helpers
- [ ] User URLs scheme-checked; server-side fetches protected against SSRF
- [ ] PDF, spreadsheet, and image tools configured safely and up to date
