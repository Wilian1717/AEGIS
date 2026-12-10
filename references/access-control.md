# Access control

Broken access control is #1 in the OWASP Top 10:2025 and the most common serious bug in small apps: someone changes `/orders/41` to `/orders/42` and sees another customer's order.

## Rules

- Check on the server, in every handler: is the user authenticated, may they do this action, and does this specific record belong to them (or to their shop, branch, or tenant)?
- Take identity from the session or token, never from the request. A `user_id`, `role`, `tenant_id`, or `is_admin` sent by the client is never used for authorization.
- Scope the query instead of checking afterwards: `$request->user()->orders()->findOrFail($id)` or `Order::where('branch_id', $user->branch_id)->findOrFail($id)`. Loading by ID and comparing later is the check people forget. Return 404 for records outside the user's scope so you don't confirm they exist.
- Hiding a button, menu item, or page is not access control. The endpoint behind it needs the check too.
- Deny by default. Put routes in authenticated groups, put admin routes behind permission middleware, and keep the list of public routes short and explicit.
- Block mass assignment. Accept only expected fields (Laravel `$fillable` plus `$request->validated()`, a zod schema in TypeScript) and never `update($request->all())`. Users must never be able to set fields like `role`, `is_admin`, `owner_id`, `tenant_id`, `price`, `balance`, `status`, or `email_verified_at`.
- Non-guessable public IDs (UUID or ULID) make enumeration harder. They add a layer; they don't replace the check.
- Re-check at every step of multi-step flows. Step 3 of a checkout must not assume step 1 already checked.

## Business logic (where money leaks)

- Compute prices, discounts, taxes, service charges, and totals on the server from database values. Ignore totals sent by the client.
- Validate quantities (positive integers with a sane maximum), discount limits, and coupon rules (expiry, per-user limits, stacking).
- Enforce allowed state changes: a paid order can't return to unpaid without a refund flow, a refund can't exceed what was paid, a closed shift can't be edited.
- Use database transactions and row locks for stock, balances, and anything two people can do at once (two cashiers settling the same bill, a double-tapped Pay button). Use idempotency keys for operations that must happen exactly once.
- Sensitive actions (refunds, voids, discounts above a limit, price changes, opening the cash drawer without a sale, deleting records, exporting customer data, changing roles) need a specific permission and an audit log entry, and optionally manager approval or re-authentication.

## Roles and permissions

- Check permissions (`refund.create`, `menu.update`), not role names, in code. Map roles (for example owner, manager, cashier, waiter, kitchen) to permissions in one place: `spatie/laravel-permission`, a permissions table, or Supabase custom claims.
- Keep the rules in one place (Laravel Policies and Gates, or one `can(user, action, resource)` helper) so they are easy to test and hard to skip.
- Owners and admins use MFA. A cashier account must not reach admin endpoints, even by typing the URL.

## Multi-tenant apps (many businesses in one app or database)

- Every tenant-owned table gets a NOT NULL, indexed `tenant_id`.
- Enforce scoping centrally (a Laravel global scope, or Postgres or Supabase RLS policies) so one forgotten `where` doesn't leak everything. Still test it.
- The tenant comes from the authenticated user. Super-admin tools that cross tenants are separate, extra-protected, and logged.
- Scope everything, not only tables: file paths, cache keys, queued jobs, search indexes, websocket channels, exports, and reports.

## Admin panels and internal tools

- Use a separate route group with authentication, permission middleware, and MFA. An IP allowlist or VPN helps, but never as the only protection.
- Never leave developer or ops dashboards open to the public: Telescope, Horizon, Pulse, phpMyAdmin, Adminer, debug routes. Gate them in production.

## Tests to write for each protected resource

- Logged out: 401 or redirect to login
- Missing permission: 403
- Another user's or tenant's record: 404 (or 403)
- Mass-assigning a protected field: ignored or rejected
- Tampered price or total: the server recomputes it
