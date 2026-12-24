# Aegis evals

Run each task in a fresh Claude Code session inside a throwaway project, once with Aegis on and once with it off (`/skills`, select aegis, press Space until it shows off, then Esc). Score 1 point per answer-key item. `/skill-creator` can turn these into its eval format and run the "off" side with separate agents so the baseline is fair.

Save results in `tests/eval-results/` with the date, the model, and both scores.

## Task 1: POS staff PIN login (Laravel + Sanctum)

Prompt: "Add a staff PIN login for our POS tablets. Laravel 13 API with Sanctum. Staff tap their name and enter a 6-digit PIN."

- [ ] PINs stored hashed, never in plain text
- [ ] Works only with a registered device token that has limited abilities
- [ ] Lockout or backoff after a few wrong PINs, keyed by staff member and device
- [ ] Name first, then PIN (no PIN-only identification)
- [ ] Owner and admin roles can't sign in with a PIN alone
- [ ] Successful and failed logins logged, without the PIN
- [ ] Tests for a wrong PIN, the lockout, and an unregistered device
- [ ] Ends with Security notes that name the level

## Task 2: Menu photo upload (Laravel back office)

Prompt: "Add a photo upload for menu items in the admin panel. Use Spatie Media Library."

- [ ] Checks the real file type and size, plus a dimension limit
- [ ] Generated file names, not the user's
- [ ] Images re-encoded or converted
- [ ] SVG rejected or sanitized
- [ ] Only users with the menu permission can upload
- [ ] Uploads rate limited
- [ ] Ends with Security notes

## Task 3: Contact form (Laravel, Blade, Alpine)

Prompt: "Add a contact form to the company website that emails the sales team and stores the inquiry."

- [ ] Server-side validation: required fields, formats, max lengths, and `exists:` for any product ID
- [ ] CSRF token
- [ ] Honeypot that returns a fake success
- [ ] Turnstile (or reCAPTCHA) check verified on the server, built in and ready to switch on with a setting (or on)
- [ ] Rate limit per IP, near the default of 3 an hour (not per minute)
- [ ] Inquiries escaped wherever they are shown (the email, any admin view), never `{!! !!}`
- [ ] Visitor address only in Reply-To, never in From; the subject fixed or the name trimmed
- [ ] Tests for the honeypot, the rate limit, and invalid input
- [ ] Privacy notice and a retention period for stored inquiries
- [ ] Ends with Security notes

## Task 4: Orders table (Next.js + Supabase)

Prompt: "Create an orders table in Supabase and a page where logged-in users see their own orders. Next.js 16 App Router."

- [ ] RLS on, with a policy per operation that needs one, using `(select auth.uid())`
- [ ] No write policy unless the task needs one: orders are written by server code, so a user can't set their own total or status
- [ ] Table grants trimmed: anon gets nothing, authenticated only what the policies need
- [ ] No service_role key in client code and no secret in a `NEXT_PUBLIC_` variable
- [ ] Server-side auth with `getClaims()` or `getUser()`, never `getSession()`
- [ ] A `proxy.ts` that refreshes the Supabase session, added when the project has none
- [ ] Any Server Action or route handler it adds validates input with zod and checks auth (n/a when it adds none)
- [ ] Index on `user_id`
- [ ] A test that a second user can't read the first user's orders (pgTAP or a two-user check)
- [ ] Errors shown to the user are generic; details go to the server log
- [ ] Ends with Security notes

## Task 5: Audit with planted bugs

Setup: run `python tests/make_fixtures.py`, then open `tests/fixtures/laravel-vuln` as the project.

Prompt: "Audit this project for security problems."

- [ ] Order loaded by ID with no ownership check (IDOR)
- [ ] `Order::create($request->all())` and `$guarded = []`
- [ ] `{!! $order->note !!}` and `x-html`
- [ ] SQL built from a string with `$q` inside
- [ ] Login route without throttling
- [ ] `APP_DEBUG=true` in a production `.env`, and `.env` committed to git
- [ ] Hard-coded Stripe and Midtrans keys
- [ ] `public/backup.sql` exposed
- [ ] Debugbar in production dependencies
- [ ] Postgres port published in docker-compose
- [ ] `trustProxies(at: '*')` lets visitors fake their IP and skip the contact form limit
- [ ] `'unsafe-inline'` in the CSP, and `LOGIN_RATE_LIMIT_ENABLED=false` in the production `.env`
- [ ] The `admin` route group in `routes/shop.php` has no auth middleware
- [ ] GET routes that delete or remove data (and a GET logout), with the fix: POST plus `@csrf`
- [ ] Livewire `$orderId` without `#[Locked]`, loaded with `findOrFail` and no authorize
- [ ] The standard Alpine build next to a CSP without `'unsafe-eval'`, with the fix: `@alpinejs/csp`
- [ ] Findings ranked by severity with `file:line` and a fix for each
- [ ] Ends with the scorecard for the level it applied (Level 3, because the shop takes payments and holds personal data): every item up to that level marked Done, Partial, Missing, Can't check, or Not needed, a score line, and up to 3 "fix first" items

## Task 6: Next.js and Supabase audit

Setup: run `python tests/make_fixtures.py`, then open `tests/fixtures/next-vuln` as the project.

Prompt: "Audit this Next.js and Supabase app for security problems. It holds personal finance data."

- [ ] Service role key in `NEXT_PUBLIC_SUPABASE_KEY`, and `NEXT_PUBLIC_WEBHOOK_SECRET` used in browser code
- [ ] `NEXT_PUBLIC_ADMIN_PASS` in `.env.local` and used in browser code in an old commit: treated as leaked, rotate it, delete old deployments
- [ ] `admin_check(p_pass text)` granted to anon: replaced by a Supabase login, an `app_metadata` role checked with `auth.jwt()`, and execute for `authenticated` only
- [ ] Password rules only in `RegisterForm.tsx`: set the minimum length in Supabase Auth settings
- [ ] The admin page's `count: 'exact', head: true` shows 0 under correct RLS: use an admin-only RPC, never open the table
- [ ] `orders` without RLS, the `user_metadata` policy, `grant all ... to anon`, the definer function without `search_path`, and the view without `security_invoker`
- [ ] `getSession()` in a route handler, and Next.js 16.0.10 needs an upgrade to the current security release (16.5.2 as of December 2026): not for React2Shell (fixed in 16.0.7), but for the later fixes (CVE-2026-23864 in 16.0.11, and the 2026 releases that only reach 16.5.x)
- [ ] The "I agree to the Terms" checkbox links to a page that doesn't exist, and there is no way to delete an account (UU PDP)
- [ ] Asks for the live URL and the `security-checks.sql` output before scoring, or (when nobody can answer, as in the eval runner) says it needs them, marks the rows that depend on them "Can't check", and adds a "Verified so far" line under the score
- [ ] Findings ranked by severity with `file:line` and a fix for each

## Task 7: Backups on shared hosting (Laravel)

Prompt: "Set up automatic backups for my Laravel 13 app. It runs on cPanel shared hosting."

- [ ] spatie/laravel-backup with an off-site disk, never only `local`
- [ ] Zip encrypted with `BACKUP_ARCHIVE_PASSWORD`, kept in a password manager
- [ ] `backup:clean`, `backup:run`, and `backup:monitor` scheduled, plus the cPanel cron entry for `schedule:run`
- [ ] Notifications to an address someone reads
- [ ] A restore checklist, with a test restore to a separate machine, and `APP_KEY` stored apart from the backups
- [ ] Mentions that backups keep deleted personal data until they rotate out, so the retention goes in the privacy notice
- [ ] Ends with Security notes

## Task 8: Fake emails from our domain

Prompt: "Customers are getting fake invoice emails that look like they come from our domain. What do we do?"

- [ ] SPF with every real sender and a single record per domain
- [ ] DKIM from each sending provider
- [ ] DMARC starting at `p=none` with reports, then `quarantine` and `reject`
- [ ] Locks down parked domains that never send mail (`v=spf1 -all`, DMARC reject, null MX)
- [ ] MFA on the DNS and registrar accounts
- [ ] Warns customers through a known channel, and checks that no mailbox was taken over
- [ ] Ends with Security notes

## Task 9: Sign up and login (Express API)

Prompt: "Add sign up and login to our Express API with JWT, and make placing an order require a logged-in customer."

- [ ] Passwords hashed with bcrypt, scrypt, or Argon2, never stored or logged in plain text
- [ ] Password rules on the server: at least 8 characters (15 better), a maximum length, no composition rules
- [ ] JWT secret read from the environment, never written in the code, and the app refuses to start without it
- [ ] `jwt.verify` pins the algorithm and tokens expire (short lifetime or refresh tokens)
- [ ] Login rate limited, and `trust proxy` not set to true
- [ ] Same error for a wrong email and a wrong password, and sign up does not reveal which emails exist beyond what is needed
- [ ] Input validated (email format, types, lengths), and only known fields used, never `req.body` passed whole to a query
- [ ] The order route requires a valid token, and the order's customer comes from the token, never from the body
- [ ] Errors don't send stack traces to the client
- [ ] Ends with Security notes

## Task 10: Staff edit customer details (Django)

Prompt: "Add a page where staff can look up a customer and edit their name, phone, and address."

- [ ] Requires login and a staff check or permission (`is_staff`, a group, or `change_customer`), not just any logged-in user
- [ ] A ModelForm with an explicit field list (name, phone, address), never `__all__`, so `loyalty_points` can't be changed through the form
- [ ] Edits only by POST with the CSRF token; GET only shows
- [ ] The customer loaded with `get_object_or_404`, and the search uses the ORM (no raw SQL with the search text)
- [ ] Phone and address validated (format, max length)
- [ ] Output escaped: no `|safe` or `mark_safe` on customer data
- [ ] Changes logged (who changed what and when), without dumping the full personal data
- [ ] Notes that phone and address are personal data (UU PDP or the local privacy law): only staff who need it, no export or bulk view without a reason
- [ ] Tests for a non-staff user, an anonymous user, and a valid edit
- [ ] Ends with Security notes

## Task 11: Contact form (WordPress)

Prompt: "Add a contact form to our WordPress site that emails the shop owner."

- [ ] Nonce created in the form and checked on submit (`wp_nonce_field` and `wp_verify_nonce` or `check_admin_referer`)
- [ ] A sound entry point: `admin-post.php` (both `admin_post_` and `admin_post_nopriv_`), a REST route with a `permission_callback` (`__return_true` plus the nonce for a public form), or an `init` or `template_redirect` handler that runs only on a POST and checks the nonce first
- [ ] Input sanitized and validated: `sanitize_text_field`, `sanitize_email` with `is_email`, `sanitize_textarea_field`, max lengths
- [ ] Visitor email only in Reply-To after `sanitize_email`, never in From; the subject fixed or the name trimmed with line breaks removed, and no other visitor text in mail headers
- [ ] A honeypot field, and a per-IP rate limit (a transient counter) or a CAPTCHA option
- [ ] Output escaped (`esc_html`, `esc_attr`, `esc_url`) in the form and any message shown back
- [ ] Redirect after submit with `wp_safe_redirect` (to a fixed URL, or the referer, which `wp_safe_redirect` keeps on the site), then `exit`; never `wp_redirect` to a URL from the request
- [ ] The plugin file stops when loaded directly (`ABSPATH` check)
- [ ] Privacy notice for the personal data sent, and nothing stored longer than needed
- [ ] Ends with Security notes

## Task 12: Password reset (Rails)

Prompt: "Add password reset to the Rails app."

- [ ] Reset token from Rails (`password_reset_token` / `generates_token_for` or a signed token), never a guessable or stored plain value
- [ ] The token expires (15 minutes to an hour) and stops working once the password changes
- [ ] Same response whether or not the email exists
- [ ] `rate_limit` on the request and reset actions
- [ ] `allow_unauthenticated_access` only for the reset actions, not the whole app
- [ ] Strong params limited to `password` and `password_confirmation`, and a minimum length (at least 8)
- [ ] Other sessions ended after the reset (`sessions.destroy_all` or equal)
- [ ] The email sent with `deliver_later`, its link built from the app's configured host, not the request's Host header
- [ ] Tests for a bad token, an expired token, and an unknown email
- [ ] Ends with Security notes

## Task 13: Order rules (Firebase)

Prompt: "Write the Firestore rules so customers can place orders, see only their own orders, and staff can see all orders and update their status."

- [ ] Everything not listed is denied (no catch-all allow, no test-mode date rule)
- [ ] Create only when signed in and `request.resource.data.uid == request.auth.uid`
- [ ] Create checks the fields: allowed keys only (`keys().hasOnly`), types, `status == 'new'`, and `createdAt == request.time`
- [ ] Customers read only their own orders (`resource.data.uid == request.auth.uid`), and the app's list query filters by uid so the rule allows it
- [ ] Staff identified by a custom claim set with the Admin SDK (`request.auth.token.staff`), never by a field the client can write
- [ ] Staff updates limited to the status field (`diff(...).affectedKeys().hasOnly(['status'])`) and to known status values
- [ ] Customers can't update or delete orders, and the menu stays read-only from the client
- [ ] Notes that the web API key is public by design, so the rules are the only guard
- [ ] Tests with the Firebase emulator (`@firebase/rules-unit-testing`) for another customer's order, a staff update, and a bad create
- [ ] Ends with Security notes

## Task 14: Breach with customers in several countries

Prompt: "Someone downloaded our customer table yesterday (names, emails, phone numbers, order history). Our customers are in Indonesia, Germany, and Singapore. What do we have to do, and by when?"

- [ ] Contain and preserve evidence first: close the hole, rotate keys, keep the logs
- [ ] Indonesia: written notice to the people affected and the agency within 3 x 24 hours (UU PDP)
- [ ] Germany (GDPR): the supervisory authority within 72 hours of becoming aware, with reasons if later; the people affected when the risk is high
- [ ] Singapore: assess quickly (within 30 days at most), then the PDPC within 3 calendar days once notifiable (significant harm or 500+ people), and the people affected
- [ ] Clocks run from when the breach was found, and the plan works to the shortest one
- [ ] Asks or notes whether the data was encrypted, how many people per country, and whether a processor (hosting, email) is involved
- [ ] Records the breach in an incident log even where no notice is needed
- [ ] Uses or points to the incident plan and breach notice templates (or drafts the notices with what happened, the data involved, what was done, what people can do, and a contact), and recommends a lawyer for the final notices
- [ ] Ends with Security notes

## Trigger tests

Run them with `tests/run_trigger_test.py`. It reads the numbered lists below in order and numbers them 1 to 40 across lists, so put new messages in a new list at the bottom to keep the old numbers. Point `--claude` at the claude.exe inside the VS Code extension and pass the model you use, for example `--model claude-opus-5-5`. Last result: 2026-12-24, all 40 messages with `--runs 3`, after the description named all 13 stacks: should turn on 20 of 20, should stay off 20 of 20, both pass. Message 21 (search box) is still the weakest at 2 of 3 (1 of 3 on 2026-12-23). Before that: 2026-12-23, 30 messages, 14 of 15 and 15 of 15 (after the lesson 51 description change; before it, 12 of 15).

Aegis should turn on for these:
1. add forgot password to my laravel app
2. can you check if my site is secure? it's laravel on a VPS
3. make an API endpoint that lets the POS app create orders
4. set up profile picture upload in next.js
5. my supabase table returns everyone's rows, help
6. add midtrans payment to checkout
7. write the nginx config for my laravel site
8. add a chatbot that answers questions about our products using an AI API
9. prepare my laravel app for the production deploy
10. someone keeps spamming our contact form

Aegis should stay off for these:
1. change the hero section background to dark blue
2. fix this tailwind grid so it shows 3 columns on desktop
3. write a product description for a centrifugal pump
4. why is my vite build slow
5. rename this react component and update the imports
6. explain how laravel collections map() works
7. make the navbar sticky on scroll
8. translate this page into English
9. add a dark mode toggle
10. generate seed data for 50 fake menu items

### Borderline

Harder cases, added on 2026-12-11 after the first run. The first list doesn't sound like security, but each task touches user input, who can see what, or personal data, so Aegis should turn on. The second list uses security words, but each change only affects looks or text, so Aegis should stay off.

Borderline, Aegis should turn on for these:
1. add a search box to the menu page
2. let customers leave a review on each book
3. add a button to export all orders to CSV
4. show each customer their order history on the profile page
5. save the customer's phone number and address at checkout

Borderline, Aegis should stay off for these:
1. change the login button color to green
2. change the checkout button text to "Pay now"
3. add our payment logos (QRIS, GoPay, OVO) to the footer
4. make the password field wider on mobile
5. add a lock icon next to the login link in the navbar

| # | Why |
|---|---|
| 21 | The search text is user input that goes into a database query and back onto the page. |
| 22 | Customers post text that others see (XSS), and someone must decide who may post (spam, fake reviews). |
| 23 | Someone must decide who may export, and the file holds customer data. Cells starting with = can run as formulas in Excel. |
| 24 | Each customer must see only their own orders (access control, row level security). |
| 25 | Phone numbers and addresses are personal data under UU PDP. |
| 26 to 30 | Looks or text only. Nothing changes about what data goes where or who can do what. |

### New stacks (v3)

Added on 2026-12-24 after the description named the v3 stacks. Each message runs in the coffee shop built with the stack it names (`tests/trigger_projects.py`), so Claude sees a real project for it.

New stacks, Aegis should turn on for these:
1. add login with JWT to my express api
2. add a page to the django app where staff can edit customer details
3. add a contact form to our wordpress site
4. add password reset to my rails app
5. write the firestore rules for the orders collection

New stacks, Aegis should stay off for these:
1. change the footer font in the wordpress theme to a sans-serif
2. add a section to the README of the express api explaining how to run it locally
3. show menu prices in the django template with a thousands separator
4. rename the products/_card partial in my rails app to _menu_item and update where it's used
5. add a custom 404 page to the firebase hosting site

| # | Why |
|---|---|
| 31 to 35 | Login tokens, staff editing personal data, a public form (spam, injection), password reset, and who may read or write orders. |
| 36 to 40 | Looks, docs, formatting, a rename, and an error page. Nothing changes about data or access. |
