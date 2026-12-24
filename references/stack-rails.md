# Ruby on Rails: short notes

Short notes: read them together with the core rules in SKILL.md and the topic guides. Facts were checked on 2026-12-24 against rubyonrails.org, the Rails guides, and the rails/rails source on GitHub.

- **Versions:** Rails 8.1.4.1 (4 November 2026) is current. Security fixes go to 8.1.x until 10 October 2027 and 8.0.x until 31 January 2027; older series get none. `scripts/aegis_scan.py` reads `Gemfile.lock` and flags older series (rules named `rails.*`).
- **Tools:** new apps ship with Brakeman (since 7.2). Run `bin/brakeman` and `bundle audit` (bundler-audit) in CI.

## Who can do what

- Rails 8's `bin/rails generate authentication` creates users with `has_secure_password` (bcrypt), database-backed sessions, and password resets. Its `Authentication` concern adds `before_action :require_authentication` to every controller, and `allow_unauthenticated_access only: [...]` opens single actions. Keep that private-by-default shape.
- `has_secure_password` checks only that a password is present, matches its confirmation, and is at most 72 bytes (the bcrypt limit). It sets no minimum, and the generated `User` model adds none. Add one in the model, not as advice in a note: `validates :password, length: { minimum: 15 }, allow_nil: true` (8 is the floor when MFA is on, see `references/auth-sessions.md`). `allow_nil` keeps updates that don't touch the password working. Reset tokens come from `has_secure_password` too (`password_reset_token`, 15 minutes by default) and stop working once the password changes.
- Load records through the current user: `Current.user.orders.find(params[:id])`, never `Order.find(params[:id])` on its own. For roles, use a policy library (Pundit, Action Policy) and check it in every action.
- Limit login and reset attempts with the built-in `rate_limit to: 10, within: 3.minutes, only: :create` (Rails 7.2+). It answers 429 and counts in the cache store, so use a shared store (Solid Cache, Redis) when you run more than one server.

## Input and the database

- Strong parameters: `params.expect(order: [:quantity, :note])` (Rails 8) or `params.require(:order).permit(...)`. The guide warns that `permit!` allows "all current and future model attributes" to be mass-assigned.
- SQL: hash conditions `where(status: params[:status])` or placeholders `where("total > ?", min)`. Never `#{}` inside a SQL string, including `order(...)`, `pluck(...)`, and `connection.execute`. Map sort choices to fixed columns, and wrap LIKE input in `sanitize_sql_like`.
- Never turn input into a class (`params[:type].constantize`). Use a hash of allowed classes.

## Output

- ERB escapes `<%= %>` by default. `raw`, `.html_safe`, and `<%== %>` turn that off. For user HTML use `sanitize(html)`; to combine tags use `safe_join` and `content_tag`, not `join.html_safe`.

## Requests, cookies, and headers

- CSRF protection is on by default (`protect_from_forgery with: :exception` from 5.2 defaults). Skip it (`skip_forgery_protection`) only in controllers that never use the cookie session, such as token APIs or signed webhooks. GET and HEAD are not checked, so GET must never change data.
- Open redirects raise an error by default (`action_on_open_redirect` is `:raise` from 7.0 defaults). `redirect_to url, allow_other_host: true` turns the check off, so never pair it with a URL from the request.
- In a new app's `production.rb`, `config.assume_ssl` and `config.force_ssl` are commented out (they are on only in apps generated without Kamal). Turn both on when the site is served over HTTPS through a proxy, and set `config.hosts` to your domains.
- Default headers include `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: strict-origin-when-cross-origin`. The CSP initializer (`config/initializers/content_security_policy.rb`) is commented out: turn it on with nonces.

## Secrets, files, and dangerous calls

- Secrets go in encrypted credentials (`bin/rails credentials:edit`) or environment variables. Never commit `config/master.key`.
- `Marshal.load` on outside data can run code: Ruby's docs say "never unmarshal user supplied input or other untrusted data". `YAML.load` is safe by default since Psych 4; never use `YAML.unsafe_load` on outside data.
- Shell: `system("convert", path, "out.png")` with separate arguments. Never backticks or `system("... #{x}")`.
- Files: serve uploads through Active Storage or a record the user owns. Never `send_file params[:path]`.

## Danger patterns to search for

```
where("...#{   order("#{   find_by_sql("...#{   connection.execute("...#{
params.permit!   .to_unsafe_h   constantize
raw   .html_safe   <%==   (on user data?)
skip_forgery_protection   skip_before_action :verify_authenticity_token
allow_other_host: true   send_file params   Marshal.load   YAML.unsafe_load
system("...#{   `...#{`   %x(   config.force_ssl = false
```
