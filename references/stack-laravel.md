# Laravel (Blade, Inertia with React, Livewire, Alpine)

Check the Laravel version in `composer.json`. Since Laravel 11, middleware, CSRF exceptions, and trusted proxies are configured in `bootstrap/app.php` instead of `app/Http/Kernel.php`.

Ready-made: `assets/laravel/SecurityHeaders.php` (headers and CSP with the Vite nonce), `assets/laravel/AccessControlTest.php` (Pest access-control tests), and `assets/nginx/security.conf`.

## Built-ins to use

**CSRF.** `@csrf` goes in every form, and protection is on by default for `web` routes. Exempt only webhook routes, which verify signatures instead. Laravel 13 calls this `preventRequestForgery`; Laravel 11 and 12 call it `validateCsrfTokens`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->preventRequestForgery(except: ['webhooks/*']);
})
```

**Validation and mass assignment.** Use Form Requests and create or update models with `$request->validated()`. Models declare `$fillable`; never combine `$guarded = []` with `$request->all()`. In development, `Model::shouldBeStrict(! app()->isProduction())` surfaces silently dropped attributes and other mistakes.

**Authorization.** Policies plus `Gate::authorize('update', $order)`, or `->can('update', 'order')` on routes. With `spatie/laravel-permission`, check permissions (`$user->can('refund.create')`) rather than role names. Scope queries to the user: `$request->user()->orders()->findOrFail($id)`.

**Escaping.** Blade `{{ }}` escapes; use `{!! !!}` only for sanitized HTML. Data for JavaScript: `@json($data)` or `{{ Js::from($data) }}`. Inside Alpine attributes: `x-data="{ name: {{ Js::from($name) }} }"`, never `'{{ $name }}'`.

**Inertia.** Every prop is sent to the browser and is visible in the page source. Pass only the fields the page needs (API Resources or `->only([...])`), never whole models with sensitive columns or relations, and never secrets. Data shared in `HandleInertiaRequests::share()` goes to every page, so keep it minimal. Authorize in the controller; hiding a React component is not a check.

**Passwords.** `Hash::make()`. Switch to Argon2id in `config/hashing.php` (`'driver' => 'argon2id'`) if the server's PHP supports it. Set the rules once in `AppServiceProvider::boot()`:

```php
Password::defaults(fn () => Password::min(8)->uncompromised());
// Use min(15) where the password is the only factor (no MFA).
```

**Login throttling.** Fortify, Breeze, and the starter kits include it. For custom logins:

```php
RateLimiter::for('login', fn (Request $request) =>
    Limit::perMinute(5)->by(Str::lower($request->input('email')).'|'.$request->ip())
);
// Route::post('/login', ...)->middleware('throttle:login');
```

**Sessions.** In the production `.env`: `SESSION_SECURE_COOKIE=true`, `SESSION_SAME_SITE=lax`, `SESSION_HTTP_ONLY=true` (the default), and a sensible `SESSION_LIFETIME`; `SESSION_ENCRYPT=true` is optional. On login call `$request->session()->regenerate()`. On logout call `Auth::logout()`, `$request->session()->invalidate()`, and `$request->session()->regenerateToken()`. After a password change, `Auth::logoutOtherDevices($password)` ends other sessions (it needs the `auth.session` middleware).

**Sanctum.**
- A first-party SPA on the same domain should use Sanctum's cookie-based SPA authentication (`$middleware->statefulApi()` and `SANCTUM_STATEFUL_DOMAINS`), not tokens in localStorage.
- Device and API tokens: give each token abilities and an expiry (`$device->createToken('pos-1', ['orders:create'], now()->addDays(30))`), check abilities with `tokenCan()` or the `abilities` and `ability` middleware, set a default `expiration` in `config/sanctum.php`, and revoke tokens when a device is lost. Sanctum stores only a SHA-256 hash of each token.

**Fortify two-factor.** Enable `Features::twoFactorAuthentication(['confirm' => true, 'confirmPassword' => true])`. Fortify doesn't force anyone to turn it on, so add a middleware that requires it for owner and admin roles.

**Encryption.** Use the `encrypted` cast for sensitive columns. Keep `APP_KEY` secret and backed up, because losing it makes encrypted data unreadable. Rotate it with `APP_PREVIOUS_KEYS` so existing data and sessions keep working.

**Signed URLs.** `URL::temporarySignedRoute('receipts.show', now()->addMinutes(10), ['receipt' => $id])` with the `signed` middleware, for downloads, unsubscribe links, and links in emails.

**Trusted proxies.** Behind Cloudflare, a load balancer, or an Nginx container, set `$middleware->trustProxies(at: [...])` to the real proxy addresses (Cloudflare's ranges or the internal Docker network), not `'*'`, unless the app is only reachable through that proxy. Otherwise `$request->ip()` is wrong and IP rate limits break.

**Files.** Validate with `mimes` and `max`; `->store()` generates names; keep private files on the `local` disk and serve them through an authorizing controller with `Storage::download()`; use the `public` disk only for truly public assets.

**Broadcasting (Reverb and Echo).** Use private or presence channels for anything that isn't public, and authorize each one in `routes/channels.php` by checking permission and branch, not just login.

**Headers and CSP.** Add a middleware that sets the headers from `browser-defenses.md`. For a nonce-based CSP, use `spatie/laravel-csp` together with `Vite::useCspNonce()`. The standard Alpine.js build needs `'unsafe-eval'`, so a strict CSP breaks it. Use the CSP build (`npm install @alpinejs/csp`, then `import Alpine from '@alpinejs/csp'`) and move complex `x-data` logic into `Alpine.data()` components instead of adding `'unsafe-eval'`.

**Admin routes.** Put every admin route group behind auth and a permission check: `Route::middleware(['auth', 'can:admin'])->prefix('admin')->group(...)`. A group that only sets a prefix is open to anyone who guesses `/admin`.

**State changes use POST.** Delete, approve, toggle, and logout routes take POST (or DELETE, PATCH) with `@csrf`. Laravel's CSRF check skips GET, so a link, an image tag, or a chat app's link preview can trigger a GET route for a logged-in user. A GET page that asks "are you sure?" and then posts is fine.

**Dashboards.** Telescope, Horizon, and Pulse are gated in production by the `viewTelescope`, `viewHorizon`, and `viewPulse` gates. Define them to allow only specific admins. Install Debugbar as a dev dependency only.

**Livewire.** Public properties can be changed from the browser. Validate and authorize inside every action, lock IDs with `#[Locked]` (`use Livewire\Attributes\Locked`), and keep secrets out of public properties. A model property (`public Post $post`) is protected automatically, so prefer it over a bare ID.

**Queues.** Jobs run later, outside the request. Keep secrets out of job payloads, and re-check that a record is still in a valid state before acting on it.

## Production checklist

- [ ] `APP_ENV=production`, `APP_DEBUG=false`, a unique `APP_KEY` that is backed up
- [ ] Web root is `public/`; `/.env`, `/.git/`, and `/storage/logs/` return 404
- [ ] Deploys run `composer install --no-dev` and `php artisan optimize`
- [ ] Telescope, Horizon, and Pulse gated; no Debugbar in production
- [ ] `SESSION_SECURE_COOKIE=true`; HTTPS enforced
- [ ] `composer audit` clean; PHP version still supported
- [ ] `LOG_LEVEL` set to info or warning; log files not web-accessible

## Danger patterns to search for

```
{!!   DB::raw(   whereRaw(   orderByRaw(   selectRaw(   havingRaw(
$request->all()   ->fill($request   $guarded = []   forceFill(
unserialize(   eval(   exec(   shell_exec(   system(   passthru(   proc_open(
withoutMiddleware(   preventRequestForgery(except:   validateCsrfTokens(except:
x-html   v-html   dangerouslySetInnerHTML
prefix('admin')   (without auth middleware?)   Route::get( ... delete|remove|approve|logout
public $..Id;   (Livewire, without #[Locked]?)   from 'alpinejs'   (next to a strict CSP?)
Storage::disk('public')   storePublicly(
APP_DEBUG=true
```

Raw query methods that use `?` bindings are fine. Flag the ones with variables inside the SQL string.
