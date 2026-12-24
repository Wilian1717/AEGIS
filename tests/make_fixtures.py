#!/usr/bin/env python3
"""Build test projects with planted security bugs (and one clean project) for the Aegis scan.

Run from the repo root:  python tests/make_fixtures.py
Writes to tests/fixtures/, which is gitignored. The fake keys are assembled at
runtime so this source file never contains a real-looking secret.
"""
import base64
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent / "fixtures"
FAKE_STRIPE = "sk_" + "live_" + "AEGISFAKEKEY1234567890abcd"
FAKE_MIDTRANS = "Mid-" + "server-" + "AEGISFAKE1234567890XYZ"


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


HEADER = b64url({"alg": "HS256", "typ": "JWT"})
SERVICE_JWT = HEADER + "." + b64url({"iss": "supabase", "role": "service_role"}) + ".AEGISFAKESIGNATURE1234"
ANON_JWT = HEADER + "." + b64url({"iss": "supabase", "role": "anon"}) + ".AEGISFAKESIGNATURE5678"


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def laravel_vuln():
    r = BASE / "laravel-vuln"
    write(r, "artisan", "#!/usr/bin/env php\n<?php // artisan\n")
    write(r, "composer.json", json.dumps({"require": {"php": "^8.3", "laravel/framework": "^11.0",
                                                       "barryvdh/laravel-debugbar": "^3.13"}}, indent=2))
    write(r, ".env", "APP_ENV=production\nAPP_DEBUG=true\nAPP_KEY=\nAPP_URL=http://shop.example.com\nDB_PASSWORD=secret\n"
                     "LOGIN_RATE_LIMIT_ENABLED=false\n")
    write(r, ".gitignore", "/vendor\n/node_modules\n")
    # v2.2 2b: every proxy trusted while limits key on the IP, a CSP with 'unsafe-inline', no HTTPS redirect.
    write(r, "bootstrap/app.php", """<?php
use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->trustProxies(at: '*');
        $middleware->append(\\App\\Http\\Middleware\\SecurityHeaders::class);
    })->create();
""")
    write(r, "app/Http/Controllers/ContactController.php", """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Inquiry;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\RateLimiter;

class ContactController extends Controller
{
    public function store(Request $request)
    {
        if (RateLimiter::tooManyAttempts('contact:' . $request->ip(), 3)) {
            return back()->withErrors(['message' => 'Too many messages. Try again later.']);
        }
        RateLimiter::hit('contact:' . $request->ip(), 3600);
        $data = $request->validate(['email' => 'required|email', 'message' => 'required|string|max:3000']);
        Inquiry::create($data);
        return back();
    }
}
""")
    write(r, "app/Http/Middleware/SecurityHeaders.php", """<?php
namespace App\\Http\\Middleware;

use Closure;
use Illuminate\\Http\\Request;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next)
    {
        $response = $next($request);
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' https://www.googletagmanager.com; object-src 'none'");
        return $response;
    }
}
""")
    write(r, "public/.htaccess", """<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
""")
    write(r, "app/Http/Controllers/OrderController.php", """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class OrderController extends Controller
{
    public function show($id)
    {
        $order = Order::findOrFail($id);
        return view('orders.show', compact('order'));
    }

    public function store(Request $request)
    {
        $order = Order::create($request->all());
        return redirect()->route('orders.show', $order);
    }

    public function search(Request $request)
    {
        $q = $request->input('q');
        $orders = DB::select("select * from orders where note like '%$q%'");
        return view('orders.index', ['orders' => $orders]);
    }

    public function resetToken()
    {
        $token = md5(rand());
        return $token;
    }
}
""")
    write(r, "app/Models/Order.php", "<?php\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\n"
             "class Order extends Model\n{\n    protected $guarded = [];\n}\n")
    write(r, "resources/views/orders/show.blade.php",
          "<h1>Order {{ $order->id }}</h1>\n<p>{!! $order->note !!}</p>\n<div x-data=\"{}\" x-html=\"note\"></div>\n")
    write(r, "routes/web.php", """<?php
use App\\Http\\Controllers\\AuthController;
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::post('/login', [AuthController::class, 'login']);
Route::get('/orders/{id}', [OrderController::class, 'show']);
Route::post('/orders', [OrderController::class, 'store']);
""")
    write(r, "public/index.php", "<?php require __DIR__.'/../bootstrap/app.php';\n")
    write(r, "public/backup.sql", "CREATE TABLE users (id int, email varchar(255));\n")
    write(r, "config/services.php", "<?php\nreturn [\n    'stripe' => ['secret' => '" + FAKE_STRIPE + "'],\n"
                                    "    'midtrans' => ['server_key' => '" + FAKE_MIDTRANS + "'],\n];\n")
    write(r, "docker-compose.yml", "services:\n  app:\n    build: .\n  db:\n    image: postgres:17\n    ports:\n"
                                   "      - \"5432:5432\"\n  redis:\n    image: redis:7\n    ports:\n      - \"127.0.0.1:6379:6379\"\n")
    # v2.2: an admin group with no auth, GET routes that change data, a Livewire ID anyone can change,
    # and the standard Alpine build next to a CSP without 'unsafe-eval' (SecurityHeaders.php).
    write(r, "routes/shop.php", """<?php

use App\\Http\\Controllers\\Admin\\DashboardController;
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::prefix('admin')->group(function () {
    Route::get('/dashboard', [DashboardController::class, 'index']);
    Route::get('/users/{user}/delete', [DashboardController::class, 'destroyUser']);
});

Route::get('/orders/{order}/items/{item}/remove', [OrderController::class, 'removeItem']);
Route::get('/logout', [OrderController::class, 'logout']);
""")
    write(r, "app/Livewire/EditOrder.php", """<?php

namespace App\\Livewire;

use App\\Models\\Order;
use Livewire\\Component;

class EditOrder extends Component
{
    public $orderId;
    public string $note = '';

    public function save()
    {
        $order = Order::findOrFail($this->orderId);
        $order->update(['note' => $this->note]);
    }

    public function render()
    {
        return view('livewire.edit-order');
    }
}
""")
    write(r, "resources/js/app.js", "import Alpine from 'alpinejs'\n\nwindow.Alpine = Alpine\nAlpine.start()\n")
    # Accepted risks for the .aegisignore test (run_tests.py passes it with --ignore-file).
    write(BASE, "laravel-vuln.aegisignore", """# rule | path glob | expires | reason
laravel.get-changes-state | routes/shop.php | 2099-01-01 | test: hidden, and the date is too far away
laravel.admin-routes-no-auth | routes/* | 2020-01-01 | test: expired, so the finding counts again
sql.no-rls | * | 2099-01-01 | test: matches nothing in this project
this line is broken
* | * | 2099-01-01 | test: a bare * is refused
livewire.unlocked-id | app/Livewire/* | someday | test: not a date
""")
    subprocess.run(["git", "init", "-q"], cwd=r, check=True)
    subprocess.run(["git", "add", "-A"], cwd=r, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"], cwd=r, check=True)


def next_vuln():
    r = BASE / "next-vuln"
    write(r, "package.json", json.dumps({"dependencies": {"next": "16.0.10", "react": "19.2.3",
                                                         "@supabase/supabase-js": "^2.50.0", "@supabase/ssr": "^0.6.0"}}, indent=2))
    write(r, ".gitignore", ".env*\n!.env.example\n")
    write(r, "app/actions.ts", "'use server'\n\nimport { createClient } from '@/lib/supabase/server'\n\n"
                               "export async function deleteOrder(id: string) {\n  const supabase = await createClient()\n"
                               "  await supabase.from('orders').delete().eq('id', id)\n}\n")
    write(r, "app/api/orders/route.ts", "import { createClient } from '@/lib/supabase/server'\n\nexport async function GET() {\n"
                                        "  const supabase = await createClient()\n  const { data: { session } } = await supabase.auth.getSession()\n"
                                        "  if (!session) return new Response('no', { status: 401 })\n  return Response.json({ ok: true })\n}\n")
    write(r, "components/AdminPanel.tsx", "'use client'\n\nimport { createClient } from '@supabase/supabase-js'\n\n"
                                          "const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)\n"
                                          "const anonKey = '" + ANON_JWT + "'\n\n"
                                          "export function Note({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />\n}\n")
    write(r, "lib/token.ts", "export function makeToken() {\n  const token = Math.random().toString(36).slice(2)\n"
                             "  localStorage.setItem('authToken', token)\n  return token\n}\n")
    write(r, "next.config.mjs", "export default {\n  images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] },\n}\n")
    write(r, "supabase/migrations/20260101000000_init.sql", """create table public.orders (id bigint primary key, user_id uuid, total numeric);
create table profiles (id uuid primary key, role text);
alter table profiles enable row level security;
create policy "admins read all" on profiles for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
create policy "public read" on profiles for select using (true);
create or replace function public.make_admin(uid uuid) returns void language plpgsql security definer as $$
begin
  update profiles set role = 'admin' where id = uid;
end;
$$;
create view public.order_totals as select user_id, sum(total) from orders group by user_id;
grant all on all tables in schema public to anon;
""")
    # Definer functions: a trigger and a checked function anon can't call are Info, an unchecked one stays Low.
    write(r, "supabase/migrations/20260102000000_functions.sql", """create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id) values (new.id);
  return new;
end;
$$;

create or replace function public.set_role(target uuid, new_role text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.jwt() -> 'app_metadata' ->> 'role') <> 'admin' then
    raise exception 'not allowed';
  end if;
  update public.profiles set role = new_role where id = target;
end;
$$;
revoke execute on function public.set_role(uuid, text) from public, anon;
grant execute on function public.set_role(uuid, text) to authenticated;

create or replace function public.order_count() returns bigint
language sql security definer set search_path = '' as $$
  select count(*) from public.orders;
$$;
""")
    write(r, "Dockerfile", "FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci\nCMD [\"npm\", \"start\"]\n")
    # v2.2 2c. Public env secrets: one used in browser code (High), one only in .env (Medium),
    # and one that an old commit used in code (High, from git history).
    write(r, ".env.local", "NEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co\nNEXT_PUBLIC_SUPABASE_KEY=" + SERVICE_JWT + "\n"
                           "NEXT_PUBLIC_ADMIN_PASS=change-me\nNEXT_PUBLIC_WEBHOOK_SECRET=fake-webhook-value\n")
    write(r, "components/WebhookTest.tsx", "'use client'\n\nexport async function sendTest() {\n"
                                           "  await fetch('/api/hook', { headers: { 'x-secret': process.env.NEXT_PUBLIC_WEBHOOK_SECRET! } })\n}\n")
    # A shared-password check anon can call (Medium), password rules only in the browser (Info),
    # and an admin page that counts rows from the browser (Info).
    write(r, "supabase/migrations/20260103000000_admin.sql", """create table public.admin_config (id int primary key, pass_hash text);
alter table public.admin_config enable row level security;

create or replace function public.admin_check(p_pass text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  return exists (select 1 from public.admin_config where pass_hash = extensions.crypt(p_pass, pass_hash));
end;
$$;
grant execute on function public.admin_check(text) to anon;
""")
    write(r, "components/RegisterForm.tsx", """'use client'

import { createClient } from '@/lib/supabase/client'

export function RegisterForm() {
  async function onSubmit(email: string, password: string) {
    if (password.length < 8 || !/[A-Z]/.test(password)) {
      alert('Weak password')
      return
    }
    await createClient().auth.signUp({ email, password })
  }
  // There is no app/terms page and no way to delete an account (eval task 6).
  return (
    <label>
      <input type="checkbox" required /> I agree to the <a href="/terms">Terms</a>
    </label>
  )
}
""")
    write(r, "app/admin/page.tsx", """'use client'

export default function AdminPage() {
  const check = (input: string) => input === process.env.NEXT_PUBLIC_ADMIN_PASS
  return null
}
""")
    git_commit(r, "first version", "2026-01-05T10:00:00")
    write(r, "app/admin/page.tsx", """'use client'

import { createClient } from '@/lib/supabase/client'

export default function AdminPage() {
  async function load(pass: string) {
    const supabase = createClient()
    const { data: ok } = await supabase.rpc('admin_check', { p_pass: pass })
    const { count } = await supabase.from('expenses').select('*', { count: 'exact', head: true })
    return { ok, count }
  }
  return null
}
""")
    git_commit(r, "move admin check to the database", "2026-01-06T10:00:00")


def git_commit(root, message, date):
    """Commit everything in a fixture so the history checks have something to read. Skipped without git."""
    if not shutil.which("git"):
        return
    env = dict(os.environ, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    ident = ["-c", "user.name=aegis-fixture", "-c", "user.email=fixture@example.invalid"]
    if not (root / ".git").exists():
        subprocess.run(["git", "init", "-q"], cwd=str(root), check=False)
    subprocess.run(["git", "add", "-A"], cwd=str(root), check=False)
    subprocess.run(["git"] + ident + ["commit", "-q", "-m", message], cwd=str(root), env=env, check=False)


def remove_tree(path):
    """git marks its object files read-only, which stops shutil.rmtree on Windows."""
    for p in path.rglob("*"):
        try:
            os.chmod(str(p), stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def next_clean():
    """Safe Next.js + Supabase code that the 2c checks must not flag."""
    r = BASE / "next-clean"
    write(r, "package.json", json.dumps({"dependencies": {"next": "16.5.2", "react": "19.2.4",
                                                         "@supabase/supabase-js": "^2.50.0", "@supabase/ssr": "^0.6.0"}}, indent=2))
    write(r, "package-lock.json", json.dumps({"name": "next-clean", "lockfileVersion": 3, "packages": {
        "node_modules/next": {"version": "16.5.2"}, "node_modules/react": {"version": "19.2.4"}}}, indent=2))
    write(r, ".gitignore", ".env*\n!.env.example\n")
    # Public values that are meant to be public, and a secret without the public prefix.
    write(r, ".env.local", "NEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=" + ANON_JWT + "\n"
                           "NEXT_PUBLIC_RECAPTCHA_SITE_KEY=6Lfake\nNEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_fake\n"
                           "ADMIN_WEBHOOK_SECRET=fake-server-only\n")
    write(r, "lib/supabase/client.ts", "import { createBrowserClient } from '@supabase/ssr'\n\nexport function createClient() {\n"
                                       "  return createBrowserClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!)\n}\n")
    # Sign-up leaves password rules to Supabase Auth settings.
    write(r, "components/SignUpForm.tsx", """'use client'

import { createClient } from '@/lib/supabase/client'

export function SignUpForm() {
  async function onSubmit(email: string, password: string) {
    const { error } = await createClient().auth.signUp({ email, password })
    if (error) alert(error.message)
  }
  return null
}
""")
    # The admin page asks an admin-only RPC for the count instead of counting rows itself.
    write(r, "app/admin/page.tsx", """'use client'

import { createClient } from '@/lib/supabase/client'

export default function AdminPage() {
  async function load() {
    const { data: total } = await createClient().rpc('admin_user_count')
    return total
  }
  return null
}
""")
    write(r, "supabase/migrations/20260101000000_init.sql", """create table public.expenses (id bigint primary key, user_id uuid not null, amount numeric);
alter table public.expenses enable row level security;
create policy "own rows read" on public.expenses for select using ((select auth.uid()) = user_id);
create policy "own rows insert" on public.expenses for insert with check ((select auth.uid()) = user_id);
create policy "own rows update" on public.expenses for update using ((select auth.uid()) = user_id);
create policy "own rows delete" on public.expenses for delete using ((select auth.uid()) = user_id);

create or replace function public.admin_user_count() returns bigint
language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.jwt() -> 'app_metadata' ->> 'role') is distinct from 'admin' then
    raise exception 'not allowed';
  end if;
  return (select count(*) from auth.users);
end;
$$;
revoke execute on function public.admin_user_count() from public, anon;
grant execute on function public.admin_user_count() to authenticated;
""")


def laravel_clean():
    r = BASE / "laravel-clean"
    write(r, "artisan", "#!/usr/bin/env php\n<?php // artisan\n")
    write(r, "composer.json", json.dumps({"require": {"php": "^8.3", "laravel/framework": "^11.0", "laravel/fortify": "^1.24"},
                                          "require-dev": {"barryvdh/laravel-debugbar": "^3.13"}}, indent=2))
    write(r, "composer.lock", json.dumps({"packages": [{"name": "laravel/framework", "version": "v11.31.0"}]}))
    write(r, ".env.example", "APP_ENV=local\nAPP_DEBUG=true\nAPP_KEY=\nAPP_URL=http://localhost\n")
    write(r, ".gitignore", "/vendor\n.env\n")
    write(r, "app/Http/Controllers/OrderController.php", """<?php
namespace App\\Http\\Controllers;

use App\\Http\\Requests\\StoreOrderRequest;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
use Illuminate\\Support\\Facades\\Gate;

class OrderController extends Controller
{
    public function show(Request $request, $id)
    {
        $order = $request->user()->orders()->findOrFail($id);
        Gate::authorize('view', $order);
        return view('orders.show', compact('order'));
    }

    public function store(StoreOrderRequest $request)
    {
        $order = $request->user()->orders()->create($request->validated());
        return redirect()->route('orders.show', $order);
    }

    public function search(Request $request)
    {
        $orders = DB::select('select * from orders where user_id = ? and note like ?', [$request->user()->id, '%' . $request->input('q') . '%']);
        return view('orders.index', ['orders' => $orders]);
    }
}
""")
    write(r, "resources/views/orders/show.blade.php", "<h1>{{ $order->id }}</h1>\n<p>{{ $order->note }}</p>\n<p>{!! __('messages.welcome') !!}</p>\n")
    write(r, "routes/web.php", "<?php\nuse Illuminate\\Support\\Facades\\Route;\n\n"
                               "Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:login');\n")
    write(r, "config/app.php", "<?php\nreturn [\n    'debug' => (bool) env('APP_DEBUG', false),\n];\n")
    write(r, "public/index.php", "<?php require __DIR__.'/../bootstrap/app.php';\n")
    # Safe output the scan must not flag: escaped where assigned, fixed strings, clean(), and test code.
    write(r, "resources/views/home.blade.php", """@php
    $slidesText = $slides->map(fn ($s) => [
        'title' => e($s->title),
        'body'  => nl2br(e($s->body)),
    ])->values();
@endphp
<section x-data="slider(@js($slidesText))">
    <h2 x-html="slidesText[current].title">{!! $slidesText[0]['title'] !!}</h2>
    <p x-html="slidesText[current].body">{!! $slidesText[0]['body'] !!}</p>
</section>
""")
    write(r, "resources/views/contact.blade.php", """<form x-data="contactText">
    <p x-html="t.privacyNote"></p>
</form>
<script>
    const contactText = { t: { privacyNote: 'By sending this form you agree to our <a href="/privacy">Privacy Policy</a>.' } }
</script>
""")
    write(r, "resources/views/sitemap.blade.php",
          "{!! '<' . '?xml version=\"1.0\" encoding=\"UTF-8\"?>' !!}\n<urlset></urlset>\n")
    write(r, "resources/views/posts/show.blade.php", "<article>{!! clean($post->body) !!}</article>\n")
    write(r, "tests/Feature/PhotoTest.php", "<?php\n\nuse Illuminate\\Support\\Facades\\Storage;\n\n"
          "it('stores the photo', function () {\n    Storage::fake('public');\n"
          "    Storage::disk('public')->assertExists('photos/menu.jpg');\n});\n")
    # v2.2 2b safe versions: named proxies, an HTTPS redirect, a nonce CSP, and limits per account and per IP.
    write(r, "bootstrap/app.php", """<?php
use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->trustProxies(at: ['10.0.0.0/8', '172.16.0.0/12']);
        $middleware->append(\\App\\Http\\Middleware\\SecurityHeaders::class);
    })->create();
""")
    write(r, "public/.htaccess", """<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{HTTPS} !=on
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
""")
    write(r, "app/Http/Middleware/SecurityHeaders.php", """<?php
namespace App\\Http\\Middleware;

use Closure;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Vite;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next)
    {
        Vite::useCspNonce();
        $nonce = Vite::cspNonce();
        $response = $next($request);
        // 'unsafe-inline' is only a fallback for old browsers; the nonce and strict-dynamic switch it off.
        $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'nonce-{$nonce}' 'strict-dynamic' 'unsafe-inline'; object-src 'none'");
        return $response;
    }
}
""")
    write(r, "app/Providers/AppServiceProvider.php", """<?php
namespace App\\Providers;

use Illuminate\\Cache\\RateLimiting\\Limit;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\RateLimiter;
use Illuminate\\Support\\ServiceProvider;
use Illuminate\\Support\\Str;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        RateLimiter::for('login', function (Request $request) {
            $email = Str::lower((string) $request->input('email'));
            return [
                Limit::perMinute(5)->by($email . '|' . $request->ip()),
                Limit::perHour(20)->by($email),
            ];
        });
    }
}
""")
    # v2.2: the safe versions. Admin groups behind auth (directly, nested, or in the controllers),
    # a confirm page before a POST, POST logout, locked or model-backed Livewire properties, and the Alpine CSP build.
    write(r, "routes/admin.php", """<?php

use App\\Http\\Controllers\\Admin\\ReportController;
use App\\Http\\Controllers\\Admin\\UserController;
use App\\Http\\Controllers\\Admin\\SettingsController;
use App\\Http\\Controllers\\PostController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware(['auth', 'can:admin'])->prefix('admin')->name('admin.')->group(function () {
    Route::get('/users', [UserController::class, 'index']);
    Route::delete('/users/{user}', [UserController::class, 'destroy']);
});

Route::middleware('auth')->group(function () {
    Route::prefix('admin/reports')->group(function () {
        Route::get('/{report}', [ReportController::class, 'show']);
    });
    Route::get('/posts/{post}/delete', [PostController::class, 'confirmDelete']);
    Route::delete('/posts/{post}', [PostController::class, 'destroy']);
    Route::post('/logout', [PostController::class, 'logout']);
});

Route::group(['prefix' => 'admin/settings'], function () {
    Route::get('/', [SettingsController::class, 'index']);
});
""")
    write(r, "app/Http/Controllers/Admin/SettingsController.php", """<?php

namespace App\\Http\\Controllers\\Admin;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Routing\\Controllers\\HasMiddleware;
use Illuminate\\Routing\\Controllers\\Middleware;

class SettingsController extends Controller implements HasMiddleware
{
    public static function middleware(): array
    {
        return [new Middleware('auth'), new Middleware('can:admin')];
    }

    public function index()
    {
        return view('admin.settings');
    }
}
""")
    write(r, "app/Livewire/EditOrder.php", """<?php

namespace App\\Livewire;

use App\\Models\\Order;
use Livewire\\Attributes\\Locked;
use Livewire\\Attributes\\Url;
use Livewire\\Component;

class EditOrder extends Component
{
    #[Locked]
    public $orderId;

    public Order $order;

    #[Url]
    public $categoryId;

    public function save()
    {
        $order = Order::findOrFail($this->orderId);
        $this->authorize('update', $order);
    }
}
""")
    write(r, "resources/js/app.js", "import Alpine from '@alpinejs/csp'\n\nwindow.Alpine = Alpine\nAlpine.start()\n")


def laravel_edge():
    """Probably safe, but still worth a look: the scan should report these as Low, never Medium or High."""
    r = BASE / "laravel-edge"
    # Laravel 13 names the CSRF exception preventRequestForgery. A signed webhook is a fair exception: Low lead.
    write(r, "bootstrap/app.php", """<?php

use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->preventRequestForgery(except: ['webhooks/midtrans']);
    })
    ->create();
""")
    write(r, "artisan", "#!/usr/bin/env php\n<?php // artisan\n")
    write(r, "composer.json", json.dumps({"require": {"php": "^8.3", "laravel/framework": "^13.0",
                                                       "mews/purifier": "^3.4"}}, indent=2))
    write(r, "composer.lock", json.dumps({"packages": [{"name": "laravel/framework", "version": "v13.2.0"}]}))
    write(r, ".gitignore", "/vendor\n.env\n")
    write(r, "app/Http/Controllers/Admin/ArticleController.php", """<?php
namespace App\\Http\\Controllers\\Admin;

use App\\Http\\Controllers\\Controller;
use App\\Models\\Article;
use Illuminate\\Http\\Request;

class ArticleController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate(['title' => 'required|string|max:150', 'body' => 'required|string']);
        $data['body'] = clean($data['body'], 'article');
        Article::create($data);
        return redirect()->route('admin.articles.index');
    }
}
""")
    write(r, "app/Http/Controllers/Admin/CategoryController.php", """<?php
namespace App\\Http\\Controllers\\Admin;

use App\\Http\\Controllers\\Controller;
use App\\Models\\Category;
use Illuminate\\Http\\Request;

class CategoryController extends Controller
{
    public function store(Request $request)
    {
        $validated = $request->validate([
            'name'      => 'required|string|max:100',
            'parent_id' => 'nullable|integer|exists:categories,id',
        ]);
        $parent = Category::find($validated['parent_id']);
        if ($parent && $parent->depth() >= 2) {
            return back()->withErrors(['parent_id' => 'Categories can only be 3 levels deep.']);
        }
        Category::create($validated);
        return redirect()->route('admin.categories.index');
    }
}
""")
    # Purifier project: raw article body is a Low lead (check it is cleaned on save).
    write(r, "resources/views/articles/show.blade.php",
          "<h1>{{ $article->title }}</h1>\n<div class=\"prose\">{!! $article->body !!}</div>\n")
    # A helper that escapes before adding <mark>: Low.
    write(r, "resources/views/search/index.blade.php", """@php
    $highlight = function (?string $text, string $query) {
        $safe = e($text);
        if (trim($query) === '') {
            return $safe;
        }
        return preg_replace('/(' . preg_quote(e($query), '/') . ')/iu', '<mark>$1</mark>', $safe);
    };
@endphp
@foreach ($products as $product)
    <a href="{{ $product->url }}">{!! $highlight($product->name, $query) !!}</a>
@endforeach
""")
    # Output joined from escaped parts: Low.
    write(r, "resources/views/products/show.blade.php",
          "<td>{!! implode('<br>', array_map(fn ($p) => e(trim($p)), explode('|', $spec))) !!}</td>\n")
    # v2.2 2b: switches off in a local .env (Info), checks that only run when a setting is on (Info),
    # and a login limit keyed by username and IP together (Low).
    write(r, ".env", "APP_ENV=local\nAPP_KEY=base64:AEGISFAKEKEYAEGISFAKEKEY=\n"
                     "LOGIN_RATE_LIMIT_ENABLED=false\nCONTACT_RATE_LIMIT_ENABLED=false\n")
    write(r, "app/Http/Controllers/Admin/AuthController.php", """<?php
namespace App\\Http\\Controllers\\Admin;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;
use Illuminate\\Support\\Facades\\RateLimiter;
use Illuminate\\Support\\Str;

class AuthController extends Controller
{
    public function login(Request $request)
    {
        $request->validate(['username' => 'required|string|max:255', 'password' => 'required']);
        $key = 'admin-login:' . Str::lower($request->input('username')) . '|' . $request->ip();
        if (config('services.login.rate_limit_enabled') && RateLimiter::tooManyAttempts($key, 5)) {
            return back()->withErrors(['username' => 'Too many attempts. Try again later.']);
        }
        if (! Auth::attempt($request->only('username', 'password'))) {
            if (config('services.login.rate_limit_enabled')) {
                RateLimiter::hit($key, 900);
            }
            return back()->withErrors(['username' => 'Invalid username or password.']);
        }
        $request->session()->regenerate();
        return redirect()->intended('/admin');
    }
}
""")
    write(r, "app/Http/Controllers/ContactController.php", """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Http;

class ContactController extends Controller
{
    public function store(Request $request)
    {
        if (config('services.recaptcha.secret_key')) {
            $check = Http::asForm()->post('https://www.google.com/recaptcha/api/siteverify', [
                'secret'   => config('services.recaptcha.secret_key'),
                'response' => $request->input('recaptcha_token'),
            ]);
            if (! ($check->json('success') ?? false)) {
                return back()->withErrors(['message' => 'Verification failed. Please try again.']);
            }
        }
        $request->validate(['email' => 'required|email', 'message' => 'required|string|max:3000']);
        return back()->with('success', 'Thanks, we will reply soon.');
    }
}
""")


# Fake `composer audit` and `npm audit` results for the --audit test (lesson 27), so it needs no network.
# acme/http-client has 16 advisories: with one finding per advisory it filled the 15-per-rule limit
# and hid the other packages. Package names are made up.
FAKE_AUDIT_TOOL = r"""import json, sys
tool, args = sys.argv[1], sys.argv[2:]
def adv(n, sev, title, affected):
    return {"advisoryId": "FAKE-%d" % n, "severity": sev, "title": title, "affectedVersions": affected}
if tool == "composer":
    ships = {
        "acme/http-client": [adv(i, s, "Fake http-client issue %d" % i, ">=2.0,<2.9.4")
                             for i, s in enumerate(["medium"] * 12 + ["high", "low", "low", "medium"], 1)],
        "acme/markdown": [adv(20, "critical", "Fake markdown XSS", "<5.2.1")],
        "acme/image-tools": [adv(21, "medium", "Fake image parsing issue", "<1.4.0"),
                             adv(22, "low", "Fake image metadata leak", "<1.4.0")],
        "acme/uploader": [adv(23, None, "Fake upload path issue, no severity given", "<3.0.2")],
    }
    dev = {
        "acme/test-helper": [adv(30, "high", "Fake test-helper issue", "<0.9.0"),
                             adv(31, "medium", "Fake test-helper issue 2", "<0.9.0")],
        "acme/debug-panel": [adv(32, "low", "Fake debug-panel issue", "<4.1.0")],
    }
    found = dict(ships) if "--no-dev" in args else dict(ships, **dev)
    print(json.dumps({"advisories": found, "abandoned": {}}))
elif tool == "npm":
    ships = {
        "acme-template": {"name": "acme-template", "severity": "high",
                          "fixAvailable": {"name": "acme-template", "version": "4.1.2", "isSemVerMajor": False}},
        "acme-parser": {"name": "acme-parser", "severity": "moderate", "fixAvailable": True},
        "acme-widget": {"name": "acme-widget", "severity": "critical", "fixAvailable": False},
    }
    dev = {
        "acme-devserver": {"name": "acme-devserver", "severity": "high",
                           "fixAvailable": {"name": "acme-build", "version": "9.0.0", "isSemVerMajor": True}},
        "acme-lint": {"name": "acme-lint", "severity": "low", "fixAvailable": False},
    }
    found = dict(ships) if "--omit=dev" in args else dict(ships, **dev)
    print(json.dumps({"auditReportVersion": 2, "vulnerabilities": found}))
"""


def audit_fake():
    """A project with lock files, plus fake composer and npm commands in fake-bin/."""
    import sys
    r = BASE / "audit-fake"
    write(r, "composer.json", '{"require": {"acme/http-client": "^2.0"}}\n')
    write(r, "composer.lock", '{"packages": [], "packages-dev": []}\n')
    write(r, "package.json", '{"name": "audit-fake", "private": true}\n')
    write(r, "package-lock.json", '{"name": "audit-fake", "lockfileVersion": 3, "packages": {}}\n')
    b = BASE / "fake-bin"
    write(b, "fake_audit.py", FAKE_AUDIT_TOOL)
    for tool in ("composer", "npm"):
        write(b, tool + ".cmd", '@"%s" "%%~dp0fake_audit.py" %s %%*\r\n' % (sys.executable, tool))
        write(b, tool, '#!/bin/sh\nexec "%s" "$(dirname "$0")/fake_audit.py" %s "$@"\n' % (sys.executable, tool))
        os.chmod(str(b / tool), 0o755)


NODE_DEPS = {"express": "5.3.0", "express-session": "1.19.0", "multer": "2.5.0", "jsonwebtoken": "9.0.3",
             "mongoose": "9.1.0", "@prisma/client": "7.2.0", "@nestjs/core": "12.7.6", "@nestjs/common": "12.7.6",
             "@nestjs/platform-fastify": "12.7.6"}


def node_lock(name, deps):
    return json.dumps({"name": name, "lockfileVersion": 3, "packages": {
        "node_modules/" + k: {"version": v} for k, v in deps.items()}}, indent=2)


def node_vuln():
    """Express and NestJS code with one planted problem per Node rule (v3 part 2a)."""
    r = BASE / "node-vuln"
    write(r, "package.json", json.dumps({"name": "node-vuln", "dependencies": NODE_DEPS}, indent=2))
    write(r, "package-lock.json", node_lock("node-vuln", NODE_DEPS))
    write(r, "src/app.js", """const express = require('express');
const session = require('express-session');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const { exec } = require('child_process');
const path = require('path');
const db = require('./db');
const { User, Order } = require('./models');

const app = express();
app.set('trust proxy', true);
app.use(express.json());
app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }));
const upload = multer({ dest: 'uploads/' });

app.get('/orders', async (req, res) => {
  const rows = await db.query(`SELECT * FROM orders WHERE status = '${req.query.status}'`);
  res.json(rows);
});

app.post('/users', async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

app.get('/files/:name', (req, res) => {
  res.sendFile(path.join(__dirname, 'files', req.params.name));
});

app.get('/login/done', (req, res) => {
  res.redirect(req.query.next);
});

app.post('/convert', upload.single('file'), (req, res) => {
  exec(`convert ${req.file.path} out.png`, () => res.send('ok'));
});

app.get('/search', async (req, res) => {
  const found = await Order.find({ $where: `this.note == '${req.query.q}'` });
  res.json(found);
});

app.get('/me', (req, res) => {
  const claims = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
  res.json(claims);
});

app.use((err, req, res, next) => {
  res.status(500).json({ message: err.message, stack: err.stack });
});

module.exports = app;
""")
    write(r, "src/main.ts", """import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule, new FastifyAdapter({ trustProxy: 1 }));
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
""")
    write(r, "src/orders/orders.controller.ts", """import { Body, Controller, Get, Post, Query } from '@nestjs/common';
import { PrismaService } from '../prisma.service';

@Controller('orders')
export class OrdersController {
  constructor(private readonly prisma: PrismaService) {}

  @Get()
  list(@Query('sort') sort: string) {
    return this.prisma.$queryRawUnsafe(`SELECT * FROM "Order" ORDER BY ${sort}`);
  }

  @Post()
  create(@Body() body: any) {
    return this.prisma.order.create({ data: body });
  }
}
""")


def node_clean():
    """The safe versions of node-vuln. Must give no Medium or High finding."""
    r = BASE / "node-clean"
    deps = dict(NODE_DEPS, helmet="9.0.0", **{"connect-redis": "9.0.0", "express-rate-limit": "8.7.6", "zod": "4.2.0"})
    write(r, "package.json", json.dumps({"name": "node-clean", "dependencies": deps}, indent=2))
    write(r, "package-lock.json", node_lock("node-clean", deps))
    write(r, ".gitignore", ".env*\\n!.env.example\\n")
    write(r, "src/app.js", """const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const { RedisStore } = require('connect-redis');
const { rateLimit } = require('express-rate-limit');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const { execFile } = require('child_process');
const { z } = require('zod');
const db = require('./db');
const redis = require('./redis');
const { User, Order } = require('./models');

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(session({
  store: new RedisStore({ client: redis }),
  secret: [process.env.SESSION_SECRET, process.env.SESSION_SECRET_OLD],
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' },
}));
const upload = multer({ dest: '/srv/uploads', limits: { fileSize: 5 * 1024 * 1024, files: 1 } });
const FILES = { terms: 'terms.pdf', menu: 'menu.pdf' };
const NEXT_PATHS = new Set(['/orders', '/account']);
const userSchema = z.object({ name: z.string().max(80), email: z.email() });

app.post('/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 }), (req, res) => res.send('ok'));

app.get('/orders', async (req, res) => {
  const rows = await db.query('SELECT * FROM orders WHERE status = $1', [String(req.query.status)]);
  res.json(rows);
});

app.post('/users', async (req, res) => {
  const { name, email } = userSchema.parse(req.body);
  const user = await User.create({ name, email });
  res.json(user);
});

app.get('/files/:name', (req, res) => {
  const file = FILES[req.params.name];
  if (!file) return res.sendStatus(404);
  res.sendFile(file, { root: '/srv/files' });
});

app.get('/login/done', (req, res) => {
  const next = String(req.query.next || '');
  res.redirect(NEXT_PATHS.has(next) ? next : '/');
});

app.post('/convert', upload.single('file'), (req, res) => {
  execFile('convert', [req.file.path, 'out.png'], () => res.send('ok'));
});

app.get('/search', async (req, res) => {
  const found = await Order.find({ note: String(req.query.q) });
  res.json(found);
});

app.get('/me', (req, res) => {
  const claims = jwt.verify(req.cookies.token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  res.json(claims);
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: 'Something went wrong' });
});

module.exports = app;
""")
    write(r, "src/main.ts", """import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule, new FastifyAdapter({ trustProxy: '10.0.0.0/8' }));
  app.useSecurityHeaders();
  app.enableCsrfProtection();
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
  await app.listen(3000);
}
bootstrap();
""")
    write(r, "src/orders/orders.controller.ts", """import { Body, Controller, Get, Post, Query } from '@nestjs/common';
import { PrismaService } from '../prisma.service';
import { CreateOrderDto } from './create-order.dto';

const SORTS = { newest: 'created_at DESC', total: 'total DESC' } as const;

@Controller('orders')
export class OrdersController {
  constructor(private readonly prisma: PrismaService) {}

  @Get(':id')
  one(@Query('id') id: string) {
    return this.prisma.$queryRaw`SELECT * FROM "Order" WHERE id = ${id}`;
  }

  @Post()
  create(@Body() dto: CreateOrderDto) {
    return this.prisma.order.create({ data: { item: dto.item, quantity: dto.quantity } });
  }
}
""")
    # Test code may use shortcuts that would be unsafe in the app: it must not be flagged.
    # Lesson 54: NestJS e2e tests live in e2e/ and end in .e2e-spec.ts.
    write(r, "e2e/orders.e2e-spec.ts", """import { ValidationPipe } from '@nestjs/common';
beforeAll(async () => {
  app.useGlobalPipes(new ValidationPipe());
});
""")
    write(r, "test/app.test.js", """const { User } = require('../src/models');
test('creates', async () => {
  const req = { body: { name: 'a' } };
  await User.create(req.body);
});
""")


def py_vuln():
    """Django, FastAPI, and Flask code with one planted problem per Python rule (v3 part 2b)."""
    r = BASE / "py-vuln"
    write(r, "requirements.txt", "django==5.2.10\ndjangorestframework==3.16.1\nfastapi==0.168.4\nflask==3.1.3\n"
                                 "pyyaml==6.0.5\nrequests==2.32.5\nsqlalchemy==2.1.10\npyjwt==2.10.1\n")
    write(r, "manage.py", "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')\n")
    write(r, "mysite/settings.py", """from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = "django-insecure-AEGISFAKEKEY1234567890"
DEBUG = True
ALLOWED_HOSTS = ["*"]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True
""")
    write(r, "shop/views.py", """import hashlib
import os
import pickle
import random
import subprocess
import tarfile

import requests
import yaml
from django.db import connection
from django.http import FileResponse, HttpResponse, HttpResponseRedirect
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt

from .models import Order, Profile


def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute(f"SELECT * FROM shop_order WHERE note LIKE '%{q}%'")
        rows = cur.fetchall()
    by_status = Order.objects.raw("SELECT * FROM shop_order WHERE status = '%s'" % request.GET["status"])
    return HttpResponse(len(rows) + len(list(by_status)))


def update_profile(request):
    Profile.objects.filter(user=request.user).update(**request.POST)
    return HttpResponse("ok")


def done(request):
    return HttpResponseRedirect(request.GET["next"])


def download(request):
    f = open(os.path.join("/srv/files", request.GET["name"]), "rb")
    return FileResponse(f)


@csrf_exempt
def webhook(request):
    return HttpResponse("ok")


def convert(request):
    subprocess.run(f"convert {request.GET['file']} out.png", shell=True)
    return HttpResponse("ok")


def preview(request):
    return HttpResponse(mark_safe(request.GET["html"]))


def restore(request):
    data = pickle.loads(request.body)
    settings = yaml.load(request.body, Loader=yaml.Loader)
    return HttpResponse(str(data) + str(settings))


def new_reset_token():
    token = str(random.randint(100000, 999999))
    return token


def legacy_hash(password):
    return hashlib.md5(password.encode()).hexdigest()


def calc(request):
    return HttpResponse(eval(request.GET["expr"]))


def fetch(url):
    return requests.get(url, verify=False, timeout=10)


def unpack(path):
    with tarfile.open(path) as tar:
        tar.extractall("/srv/unpacked")
""")
    write(r, "shop/forms.py", """from django import forms

from .models import Order


class OrderForm(forms.ModelForm):
    class Meta:
        model = Order
        fields = "__all__"
""")
    write(r, "shop/templates/shop/order.html", "<h1>Order {{ order.id }}</h1>\n<p>{{ order.note|safe }}</p>\n")
    # Lesson 55: HTML built on the server (a name ending in html) and a plain text email are only Low leads.
    write(r, "shop/templates/shop/post.html", "<article>{{ post.body_html|safe }}</article>\n")
    write(r, "shop/templates/registration/password_reset_email.txt.html",
          "{% autoescape off %}\nReset your password: {{ protocol }}://{{ domain }}{{ url }}\n{% endautoescape %}\n")
    write(r, "api/main.py", """import jwt
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import text

app = FastAPI()


@app.get("/orders")
def orders(sort: str, db=None):
    return db.execute(text("SELECT * FROM orders ORDER BY " + sort))


@app.get("/me")
def me(token: str):
    return jwt.decode(token, options={"verify_signature": False})


@app.get("/go")
def go(request: Request):
    return RedirectResponse(request.query_params["next"])
""")
    write(r, "webapp/app.py", """from flask import Flask, request, send_file
from jinja2 import Environment, FileSystemLoader

app = Flask(__name__)
app.secret_key = "dev-key-123"
emails = Environment(loader=FileSystemLoader("templates"))


@app.route("/file")
def file():
    return send_file(request.args["path"])


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
""")
    write(r, "Procfile", 'web: uvicorn api.main:app --proxy-headers --forwarded-allow-ips="*"\n')


def py_clean():
    """The safe versions of py-vuln. Must give no Medium or High finding."""
    r = BASE / "py-clean"
    write(r, "requirements.txt", "django==6.1.4\ndjango-axes==8.0.0\nfastapi==0.168.4\nflask==3.1.3\nslowapi==0.1.9\n"
                                 "nh3==0.3.0\npyyaml==6.0.5\nrequests==2.32.5\nsqlalchemy==2.1.10\npyjwt==2.10.1\n")
    write(r, "manage.py", "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings.base')\n")
    write(r, "mysite/settings/base.py", """import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
ALLOWED_HOSTS = ["shop.example.com"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "axes.middleware.AxesMiddleware",
]
SECURE_HSTS_SECONDS = 31536000
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
CORS_ALLOWED_ORIGINS = ["https://shop.example.com"]
CORS_ALLOW_CREDENTIALS = True
""")
    # A developer's own settings may switch things on: they are not flagged.
    write(r, "mysite/settings/local.py", 'from .base import *\n\nDEBUG = True\nSECRET_KEY = "local-only-key"\nALLOWED_HOSTS = ["*"]\n')
    write(r, "shop/views.py", """import hashlib
import json
import secrets
import subprocess
import tarfile

import requests
import yaml
from django.contrib.auth.hashers import make_password
from django.db import connection
from django.http import FileResponse, HttpResponse, HttpResponseRedirect
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.safestring import mark_safe
from django.utils.translation import gettext as _

from .forms import ProfileForm
from .models import Order

FILES = {"terms": "/srv/files/terms.pdf", "menu": "/srv/files/menu.pdf"}


def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM shop_order WHERE note LIKE %s", ["%" + q + "%"])
        rows = cur.fetchall()
    by_status = Order.objects.raw("SELECT * FROM shop_order WHERE status = %s", [request.GET["status"]])
    return HttpResponse(len(rows) + len(list(by_status)))


def update_profile(request):
    form = ProfileForm(request.POST, instance=request.user.profile)
    if form.is_valid():
        form.save()
    return HttpResponse("ok")


def done(request):
    nxt = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):
        nxt = "/"
    return HttpResponseRedirect(nxt)


def download(request):
    path = FILES.get(request.GET.get("name"))
    if path is None:
        return HttpResponse(status=404)
    return FileResponse(open(path, "rb"))


def convert(path):
    subprocess.run(["convert", path, "out.png"], check=True)


def preview(note):
    # Lesson 56: a translated fixed string is safe to mark safe.
    warning = mark_safe(_("<strong>Do not share this link.</strong>"))
    return format_html("<p>{}</p>", note) + mark_safe("<br>") + warning


def restore(request):
    data = json.loads(request.body)
    settings = yaml.safe_load(request.body)
    return HttpResponse(str(data) + str(settings))


def new_reset_token():
    token = secrets.token_urlsafe(32)
    return token


def store_password(password):
    return make_password(password)


def checksum(blob):
    return hashlib.sha256(blob).hexdigest()


def fetch(url):
    return requests.get(url, timeout=10)


def unpack(path):
    with tarfile.open(path) as tar:
        tar.extractall("/srv/unpacked", filter="data")
""")
    write(r, "shop/forms.py", """from django import forms

from .models import Profile


class ProfileForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ["display_name", "phone"]
""")
    write(r, "shop/templates/shop/order.html", "<h1>Order {{ order.id }}</h1>\n<p>{{ order.note }}</p>\n")
    write(r, "api/main.py", """import os

import jwt
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from sqlalchemy import text

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://shop.example.com"], allow_credentials=True)
QUERIES = {
    "newest": text("SELECT * FROM orders WHERE user_id = :uid ORDER BY created_at DESC"),
    "total": text("SELECT * FROM orders WHERE user_id = :uid ORDER BY total DESC"),
}


@app.get("/orders")
def orders(user_id: int, sort: str = "newest", db=None):
    return db.execute(QUERIES.get(sort, QUERIES["newest"]), {"uid": user_id})


@app.get("/me")
def me(token: str):
    return jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])


@app.get("/go")
def go():
    return RedirectResponse("/orders")
""")
    write(r, "webapp/app.py", """import os

from flask import Flask, render_template, send_from_directory
from jinja2 import Environment, FileSystemLoader, select_autoescape

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
emails = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())


@app.route("/file/<name>")
def file(name):
    return send_from_directory("/srv/files", name)


@app.route("/")
def index():
    return render_template("index.html", config={"theme": "light"})


if __name__ == "__main__":
    app.run()
""")
    write(r, "webapp/templates/index.html", "<script>const config = {{ config|tojson|safe }};</script>\n")
    write(r, "Procfile", 'web: uvicorn api.main:app --proxy-headers --forwarded-allow-ips="10.0.0.5"\n')
    write(r, "tests/test_views.py", "import pickle\n\n\ndef test_calc():\n    assert eval('1 + 1') == 2\n    pickle.loads(pickle.dumps(1))\n")


def py_flask():
    """A small Flask app with no security headers and no rate limiting (two Low findings)."""
    r = BASE / "py-flask"
    write(r, "requirements.txt", "flask==3.1.3\n")
    write(r, "app.py", """import os

from flask import Flask, render_template

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]


@app.route("/")
def index():
    return render_template("index.html")
""")


WP_CONFIG_TAIL = """
$table_prefix = 'wp_';
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
"""


def wp_core(r, version):
    """Just enough WordPress core to be detected. Core code is skipped by the scan, so its planted bugs must not show."""
    write(r, "wp-includes/version.php", "<?php\n$wp_version = '%s';\n$required_php_version = '7.4';\n" % version)
    write(r, "wp-includes/class-wp-hook-demo.php", "<?php\nfunction core_demo( $code ) { return eval( $code ); }\n")
    write(r, "wp-admin/admin-demo.php", "<?php\necho $_GET['page'];\n")
    write(r, "wp-login.php", "<?php\necho $_REQUEST['redirect_to'];\n")
    write(r, "index.php", "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n")


def wp_vuln():
    r = BASE / "wp-vuln"
    wp_core(r, "7.1.4")
    write(r, "wp-config.php", """<?php
define( 'DB_NAME', 'shop' );
define( 'DB_USER', 'shop' );
define( 'DB_PASSWORD', 'Sh0p-db-pass-2026' );
define( 'DB_HOST', 'localhost' );

define( 'AUTH_KEY',         'put your unique phrase here' );
define( 'SECURE_AUTH_KEY',  'put your unique phrase here' );

define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
""" + WP_CONFIG_TAIL)
    write(r, "wp-content/plugins/shop-tools/shop-tools.php", """<?php
/**
 * Plugin Name: Shop Tools
 * Description: Orders, votes, and settings for the shop.
 */
defined( 'ABSPATH' ) || exit;

function shop_orders_by_status( $status ) {
	global $wpdb;
	return $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE status = '$status'" );
}

function shop_order_by_email( $email ) {
	global $wpdb;
	$sql = "SELECT * FROM {$wpdb->prefix}shop_orders WHERE email = '" . $email . "'";
	return $wpdb->get_row( $sql );
}

function shop_find( $name, $id ) {
	global $wpdb;
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE name = '$name' AND id = %d", $id ) );
}

function shop_count_ref( $ref ) {
	global $wpdb;
	return $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}shop_orders WHERE ref = '" . esc_sql( $ref ) . "'" );
}

add_action( 'rest_api_init', function () {
	register_rest_route( 'shop/v1', '/orders/(?P<id>\\d+)', array(
		'methods'  => 'GET',
		'callback' => 'shop_rest_order',
	) );
	register_rest_route( 'shop/v1', '/orders/(?P<id>\\d+)/refund', array(
		'methods'             => WP_REST_Server::CREATABLE,
		'callback'            => 'shop_rest_refund',
		'permission_callback' => '__return_true',
	) );
} );

add_action( 'wp_ajax_shop_delete', 'shop_delete' );
function shop_delete() {
	global $wpdb;
	$wpdb->query( "DELETE FROM {$wpdb->prefix}shop_orders WHERE id = " . $_POST['id'] );
	wp_send_json_success();
}

add_action( 'wp_ajax_nopriv_shop_vote', 'shop_vote' );
function shop_vote() {
	update_post_meta( absint( $_POST['product'] ), 'shop_votes', absint( $_POST['votes'] ) );
	wp_send_json_success();
}

class Shop_Settings {
	public function __construct() {
		add_action( 'wp_ajax_shop_save_settings', array( $this, 'save' ) );
		add_action( 'admin_post_shop_export', array( $this, 'export' ) );
	}

	public function save() {
		check_ajax_referer( 'shop_settings' );
		if ( ! is_admin() ) {
			wp_send_json_error();
		}
		update_option( 'shop_settings', array_map( 'sanitize_text_field', wp_unslash( $_POST['settings'] ) ) );
		wp_send_json_success();
	}

	public function export() {
		check_admin_referer( 'shop_export' );
		file_put_contents( WP_CONTENT_DIR . '/shop-export.csv', shop_export_csv() );
		wp_safe_redirect( admin_url( 'admin.php?page=shop' ) );
		exit;
	}
}

function shop_back() {
	wp_redirect( $_GET['return_to'] );
	exit;
}

function shop_prefs() {
	return maybe_unserialize( wp_unslash( $_COOKIE['shop_prefs'] ) );
}

function shop_quick_order() {
	extract( $_POST );
	return shop_create_order( $product, $qty );
}

function shop_magic_login() {
	wp_set_auth_cookie( absint( $_GET['uid'] ) );
	wp_safe_redirect( home_url() );
	exit;
}
""")
    write(r, "wp-content/plugins/shop-tools/includes/import.php", """<?php
defined( 'ABSPATH' ) || exit;

function shop_import_receipt() {
	$dest = wp_upload_dir()['basedir'] . '/receipts/' . basename( $_FILES['receipt']['name'] );
	move_uploaded_file( $_FILES['receipt']['tmp_name'], $dest );
	return $dest;
}
""")
    # Written with Windows line endings on every system (lesson 58), with two queries marked as reviewed (lesson 57).
    p = r / "wp-content/plugins/shop-tools/includes/report.php"
    p.write_bytes("""<?php
function shop_report( $status ) {
	global $wpdb;
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- status comes from a fixed list.
	return $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE status = '$status'" );
}

function shop_report_column( $col ) {
	global $wpdb;
	return $wpdb->get_var( $wpdb->prepare( "SELECT {$col} FROM {$wpdb->posts} WHERE ID = %d", 5 ) ); // phpcs:ignore
}
""".replace("\n", "\r\n").encode("utf-8"))
    write(r, "wp-content/plugins/shop-tools/admin/page.php", """<?php
defined( 'ABSPATH' ) || exit;
if ( ! is_admin() ) {
	wp_die( 'Not allowed' );
}
echo '<a href="admin.php?page=shop&tab=' . $_GET['tab'] . '">Back</a>';
""")
    write(r, "wp-content/themes/shopfront/style.css", "/*\nTheme Name: Shopfront\n*/\n")
    write(r, "wp-content/themes/shopfront/search.php", """<?php get_header(); ?>
<p>Don't see it? Try another word.</p>
<h1>Results for <?php echo $_GET['s']; ?></h1>
<input type="text" name="q" value="<?= $_GET['q'] ?>">
<p class="note"><?php echo "Sorted by {$_REQUEST['sort']}"; ?></p>
<?php get_footer(); ?>
""")
    git_commit(r, "shop site", "2026-12-01T10:00:00")


def wp_clean():
    r = BASE / "wp-clean"
    wp_core(r, "7.2")
    write(r, "wp-config.php", """<?php
define( 'DB_NAME', getenv( 'DB_NAME' ) );
define( 'DB_USER', getenv( 'DB_USER' ) );
define( 'DB_PASSWORD', getenv( 'DB_PASSWORD' ) );
define( 'DB_HOST', getenv( 'DB_HOST' ) );

define( 'AUTH_KEY',         getenv( 'WP_AUTH_KEY' ) );
define( 'SECURE_AUTH_KEY',  getenv( 'WP_SECURE_AUTH_KEY' ) );

define( 'WP_DEBUG', getenv( 'WP_ENVIRONMENT_TYPE' ) === 'local' );
define( 'WP_DEBUG_DISPLAY', false );
define( 'DISALLOW_FILE_EDIT', true );
""" + WP_CONFIG_TAIL)
    write(r, "wp-content/mu-plugins/hardening.php", """<?php
add_action( 'send_headers', function () {
	header( "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'" );
	header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains' );
	header( 'X-Content-Type-Options: nosniff' );
} );

add_action( 'wp_login_failed', function ( $username ) {
	$key  = 'login_fail_' . md5( $_SERVER['REMOTE_ADDR'] );
	$hits = (int) get_transient( $key );
	set_transient( $key, $hits + 1, 15 * MINUTE_IN_SECONDS );
} );
""")
    write(r, "wp-content/plugins/shop-tools/shop-tools.php", """<?php
/**
 * Plugin Name: Shop Tools
 */
defined( 'ABSPATH' ) || exit;

function shop_orders_by_status( $status ) {
	global $wpdb;
	return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE status = %s", $status ) );
}

function shop_recent() {
	global $wpdb;
	$table = $wpdb->prefix . 'shop_orders';
	return $wpdb->get_results( "SELECT * FROM $table ORDER BY id DESC LIMIT 20" );
}

function shop_delete_one( $id ) {
	global $wpdb;
	return $wpdb->query( "DELETE FROM {$wpdb->prefix}shop_orders WHERE id = " . absint( $id ) );
}

function shop_count_for( $user_id ) {
	global $wpdb;
	return $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}shop_orders WHERE user_id = " . (int) $user_id );
}

function shop_many( $ids ) {
	global $wpdb;
	$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
	return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE id IN ($placeholders)", $ids ) );
}

function shop_search( $term ) {
	global $wpdb;
	$sql = $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}shop_orders WHERE note LIKE %s", '%' . $wpdb->esc_like( $term ) . '%' );
	return $wpdb->get_results( $sql );
}

function shop_built( $args ) {
	global $wpdb;
	$sql = shop_build_sql( $args );
	return $wpdb->get_results( $sql );
}

function shop_count_or_list( $type ) {
	global $wpdb;
	$sql  = ( 'count' === $type ) ? 'SELECT COUNT(*)' : 'SELECT ID';
	$sql .= " FROM {$wpdb->posts} WHERE post_type = 'shop_order'";
	return $wpdb->get_var( $sql );
}

function shop_by_ids( $ids ) {
	global $wpdb;
	$list = implode( ',', array_map( 'absint', $ids ) );
	return $wpdb->get_results( "SELECT * FROM {$wpdb->posts} WHERE ID IN ($list)" );
}

class Shop_Blob {
	public static function unserialize( $blob ) {
		return json_decode( $blob, true );
	}
}

function shop_blob( $raw ) {
	return unserialize( $raw, array( 'allowed_classes' => false ) );
}

function shop_slug() {
	return uniqid( 'order-', true ) . '-' . wp_generate_password( 32, false );
}

function shop_autoload_count() {
	global $wpdb;
	return $wpdb->get_var( 'SELECT COUNT(*) FROM wp_options WHERE option_name = \\'$literal\\'' );
}

add_action( 'rest_api_init', function () {
	register_rest_route( 'shop/v1', '/orders/(?P<id>\\d+)', array(
		'methods'             => 'GET',
		'callback'            => 'shop_rest_order',
		'permission_callback' => function () {
			return current_user_can( 'edit_shop_orders' );
		},
	) );
	register_rest_route( 'shop/v1', '/products', array(
		'methods'             => 'GET',
		'callback'            => 'shop_rest_products',
		'permission_callback' => '__return_true',
	) );
} );

add_action( 'wp_ajax_shop_delete', 'shop_delete' );
function shop_delete() {
	check_ajax_referer( 'shop_delete' );
	if ( ! current_user_can( 'delete_shop_orders' ) ) {
		wp_send_json_error( null, 403 );
	}
	global $wpdb;
	$wpdb->delete( $wpdb->prefix . 'shop_orders', array( 'id' => absint( $_POST['id'] ) ), array( '%d' ) );
	wp_send_json_success();
}

add_action( 'wp_ajax_nopriv_shop_load_more', 'shop_load_more' );
add_action( 'wp_ajax_shop_load_more', 'shop_load_more' );
function shop_load_more() {
	wp_send_json_success( shop_products_page( absint( $_GET['page'] ?? 1 ) ) );
}

add_action( 'wp_ajax_nopriv_shop_contact', 'shop_contact' );
function shop_contact() {
	check_ajax_referer( 'shop_contact' );
	wp_mail( get_option( 'admin_email' ), 'Contact', sanitize_textarea_field( wp_unslash( $_POST['message'] ) ) );
	wp_send_json_success();
}

if ( ! is_admin() ) {
	return;
}

function shop_admin_guard() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Not allowed', 'shop' ) );
	}
}

function shop_back() {
	wp_safe_redirect( wp_unslash( $_GET['return_to'] ?? '' ) );
	exit;
}

function shop_prefs() {
	return maybe_unserialize( get_option( 'shop_prefs' ) );
}

function shop_upload() {
	return wp_handle_upload( $_FILES['receipt'], array( 'test_form' => false, 'mimes' => array( 'pdf' => 'application/pdf' ) ) );
}

function shop_login( $user, $password ) {
	if ( wp_check_password( $password, $user->user_pass, $user->ID ) ) {
		wp_set_auth_cookie( $user->ID );
	}
}
""")
    write(r, "wp-content/themes/shopfront/style.css", "/*\nTheme Name: Shopfront\n*/\n")
    write(r, "wp-content/themes/shopfront/search.php", """<?php get_header(); ?>
<p>Don't see it? Try another word.</p>
<h1>Results for <?php echo esc_html( wp_unslash( $_GET['s'] ?? '' ) ); ?></h1>
<input type="text" name="q" value="<?= esc_attr( wp_unslash( $_GET['q'] ?? '' ) ) ?>">
<a class="<?php echo isset( $_GET['tab'] ) && 'orders' === $_GET['tab'] ? 'active' : ''; ?>">Orders</a>
<a class="<?php echo $_GET['view'] === 'grid' ? 'on' : ''; ?>">Grid</a>
<span><?php echo (int) $_GET['paged']; ?></span>
<?php printf( '<a href="%s">Back</a>', esc_url( $_GET['ref'] ?? home_url() ) ); ?>
<?php get_footer(); ?>
""")
    write(r, "wp-content/plugins/shop-tools/tests/test-orders.php", """<?php
class Test_Orders extends WP_UnitTestCase {
	public function test_delete() {
		global $wpdb;
		$id = self::factory()->post->create();
		$wpdb->query( "DELETE FROM $wpdb->posts WHERE ID = $id" );
		echo $_GET['debug'];
		$this->assertNotEmpty( unserialize( self::$fixture ) );
	}
}
""")
    git_commit(r, "shop site", "2026-12-01T10:00:00")


def more_vuln():
    """One project root holding a Rails app, a Spring app, an ASP.NET Core app, a Go service, and Firebase rules."""
    r = BASE / "more-vuln"
    # Rails
    write(r, "Gemfile", 'source "https://rubygems.org"\ngem "rails", "~> 7.1.5"\n')
    write(r, "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.5)\n      actionpack (= 7.1.5)\n")
    write(r, "app/controllers/orders_controller.rb", """class OrdersController < ApplicationController
  skip_before_action :verify_authenticity_token

  def index
    @orders = Order.where("status = '#{params[:status]}'").order("#{params[:sort]} DESC")
  end

  def create
    @order = Order.create(params.require(:order).permit!)
    redirect_to params[:return_to], allow_other_host: true
  end

  def export
    system("zip /tmp/orders.zip #{params[:name]}")
    send_file params[:path]
  end

  def restore
    state = Marshal.load(Base64.decode64(cookies[:cart]))
    klass = params[:type].constantize
    klass.new(state)
  end
end
""")
    write(r, "app/views/orders/show.html.erb", """<h1><%= @order.title %></h1>
<div class="note"><%= raw @order.note %></div>
<p><%== @order.summary %></p>
<p><%= @order.footer.html_safe %></p>
""")
    write(r, "config/environments/production.rb", "Rails.application.configure do\n  config.force_ssl = false\nend\n")
    # Lesson 61: reviewed or joined output is a Low lead.
    write(r, "app/helpers/orders_helper.rb", """module OrdersHelper
  def qr(text)
    RQRCode::QRCode.new(text).as_svg.html_safe # rubocop:disable Rails/OutputSafety
  end

  def owner_links(order)
    order.owners.map { |o| link_to(o.name, o) }.join(", ").html_safe
  end
end
""")
    # Spring
    write(r, "pom.xml", """<project><parent><groupId>org.springframework.boot</groupId>
<artifactId>spring-boot-starter-parent</artifactId><version>4.2.1</version></parent></project>
""")
    write(r, "src/main/java/shop/OrderRepository.java", """package shop;

public class OrderRepository {
    public List<Order> byStatus(String status) {
        return jdbcTemplate.query("SELECT * FROM orders WHERE status = '" + status + "'", mapper);
    }

    public List<Order> search(String q) {
        return em.createNativeQuery("SELECT * FROM orders WHERE note LIKE '%" + q + "%'").getResultList();
    }
}
""")
    write(r, "src/main/java/shop/SecurityConfig.java", """package shop;

public class SecurityConfig {
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
            .authorizeHttpRequests(a -> a.requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().permitAll());
        return http.build();
    }

    PasswordEncoder encoder() { return NoOpPasswordEncoder.getInstance(); }

    CorsConfigurationSource cors() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOriginPatterns(List.of("*"));
        c.setAllowCredentials(true);
        return source(c);
    }

    HttpClient client() {
        return HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE).build();
    }

    Object read(byte[] data) throws Exception {
        return new ObjectInputStream(new ByteArrayInputStream(data)).readObject();
    }
}
""")
    write(r, "src/main/resources/application.properties", """management.endpoints.web.exposure.include=*
spring.web.error.include-stacktrace=always
spring.h2.console.enabled=true
""")
    # ASP.NET Core
    write(r, "Shop.Api.csproj", """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
</Project>
""")
    write(r, "Program.cs", """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.SetIsOriginAllowed(_ => true).AllowCredentials()));
var app = builder.Build();
app.UseDeveloperExceptionPage();
app.MapPost("/orders/import", (Order o) => Results.Ok()).DisableAntiforgery();
app.Run();
""")
    write(r, "Data/OrderQueries.cs", """public class OrderQueries
{
    public List<Order> ByStatus(ShopDb db, string status) =>
        db.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Status = '{status}'").ToList();

    public int Purge(ShopDb db, string before) =>
        db.Database.ExecuteSqlRaw("DELETE FROM Orders WHERE CreatedAt < '" + before + "'");

    public IEnumerable<Order> Search(IDbConnection conn, string q) =>
        conn.Query<Order>($"SELECT * FROM Orders WHERE Note LIKE '%{q}%'");

    public HttpClient Client() => new HttpClient(new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true
    });

    public object Load(string json) => JsonConvert.DeserializeObject(json,
        new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
}
""")
    write(r, "Pages/Orders/Detail.cshtml", """@page
<h1>@Model.Order.Title</h1>
<div>@Html.Raw(Model.Order.Note)</div>
""")
    write(r, "appsettings.json", """{
  "ConnectionStrings": { "Shop": "Server=db;Database=shop;User Id=shop;Password=Sh0pDbPass2026;" },
  "Payments": { "ClientSecret": "cs_live_8f2b9c1d7e6a" }
}
""")
    # Go
    write(r, "go.mod", "module example.com/shop\n\ngo 1.26\n\nrequire github.com/gin-gonic/gin v1.12.0\n")
    write(r, "cmd/api/main.go", """package main

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net/http"
	"os/exec"
	"path/filepath"
	"text/template"
)

func orders(w http.ResponseWriter, r *http.Request) {
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM orders WHERE status = '%s'", r.FormValue("status")))
	defer rows.Close()
	t := template.Must(template.New("x").Parse("<h1>{{.}}</h1>"))
	t.Execute(w, r.FormValue("q"))
}

func export(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", "zip /tmp/out.zip "+r.FormValue("name")).Run()
	http.ServeFile(w, r, filepath.Join("/srv/files", r.FormValue("file")))
}

func resetToken() string {
	token := fmt.Sprint(rand.Intn(1000000))
	return token
}

var client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

func main() {
	http.HandleFunc("/orders", orders)
	http.ListenAndServe(":8080", nil)
}
""")
    write(r, "internal/web/page.go", """package web

import "html/template"

func note(s string) template.HTML { return template.HTML(s) }
""")
    # Firebase
    write(r, "firebase.json", '{ "firestore": { "rules": "firestore.rules" }, "storage": { "rules": "storage.rules" } }\n')
    write(r, "firestore.rules", """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /products/{id} {
      allow read: if true;
    }
    match /orders/{id} {
      allow read, write: if true;
    }
    match /{document=**} {
      allow read, write: if request.time < timestamp.date(2027, 1, 20);
    }
  }
}
""")
    write(r, "storage.rules", """rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write: if request.auth != null;
    }
  }
}
""")
    write(r, "database.rules.json", '{ "rules": { ".read": true, ".write": true } }\n')


def more_clean():
    r = BASE / "more-clean"
    # Rails
    write(r, "Gemfile", 'source "https://rubygems.org"\ngem "rails", "~> 8.1.4"\n')
    write(r, "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (8.1.4.1)\n      actionpack (= 8.1.4.1)\n")
    write(r, "app/controllers/orders_controller.rb", """class OrdersController < ApplicationController
  SORTS = { "newest" => "created_at DESC", "total" => "total DESC" }.freeze

  def index
    @orders = Current.user.orders.where(status: params[:status]).order(SORTS.fetch(params[:sort], "created_at DESC"))
    @matches = Order.where("note LIKE ?", "%#{Order.sanitize_sql_like(params[:q].to_s)}%")
  end

  def create
    @order = Current.user.orders.create(params.expect(order: [:quantity, :note]))
    redirect_to @order
  end

  def export
    system("zip", "/tmp/orders.zip", params[:name].to_s)
    send_file Current.user.exports.find(params[:id]).path
  end
end
""")
    write(r, "app/controllers/webhooks_controller.rb", """class WebhooksController < ActionController::API
  def create
    head :ok
  end
end
""")
    write(r, "app/views/orders/show.html.erb", """<h1><%= @order.title %></h1>
<p>Our raw materials come from local farms.</p>
<div class="note"><%= sanitize @order.note %></div>
<p><%= "<br>".html_safe %></p>
<%= raw("<hr>") %>
""")
    write(r, "config/environments/production.rb", "Rails.application.configure do\n  config.force_ssl = true\nend\n")
    # Lessons 60 and 61: Markdown backticks in a string, "raw" as a name, a predicate, and a plain text email.
    write(r, "app/models/download.rb", """class Download < ApplicationRecord
  def denied_message(gem)
    "Use the `owner` input and check the pending publisher for #{gem.name}."
  end

  def domain(raw)
    raw.include?("@") ? raw.split("@").last : raw
  end

  def safe?(result)
    result.html_safe? ? result : result.to_s
  end
end
""")
    write(r, "db/migrate/20260101000000_create_downloads.rb", """class CreateDownloads < ActiveRecord::Migration[8.1]
  def change
    create_table :downloads do |t|
      t.string :raw
    end
  end
end
""")
    write(r, "app/views/order_mailer/confirm.text.erb", "Confirm: <%= confirm_url(token: @order.token.html_safe) %>\n")
    write(r, "test/models/order_test.rb", """class OrderTest < ActiveSupport::TestCase
  test "legacy" do
    Order.where("id = #{orders(:one).id}")
    Marshal.load(Marshal.dump(1))
  end
end
""")
    # Spring
    write(r, "build.gradle.kts", 'plugins { id("org.springframework.boot") version "4.2.1" }\n')
    write(r, "src/main/java/shop/OrderRepository.java", """package shop;

public class OrderRepository {
    public List<Order> byStatus(String status) {
        return jdbcTemplate.query("SELECT * FROM orders WHERE status = ?", mapper, status);
    }

    public List<Order> recent(int limit) {
        return jdbcTemplate.query("SELECT * FROM orders ORDER BY created_at DESC LIMIT " + "20", mapper);
    }
}
""")
    write(r, "src/main/java/shop/SecurityConfig.java", """package shop;

public class SecurityConfig {
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.requestMatchers("/", "/products/**").permitAll().anyRequest().authenticated());
        return http.build();
    }

    PasswordEncoder encoder() { return PasswordEncoderFactories.createDelegatingPasswordEncoder(); }

    CorsConfigurationSource cors() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(List.of("https://shop.example"));
        c.setAllowCredentials(true);
        return source(c);
    }
}
""")
    write(r, "src/main/resources/application.properties", "management.endpoints.web.exposure.include=health,info\n")
    write(r, "src/main/resources/application-dev.properties", "spring.h2.console.enabled=true\nspring.web.error.include-stacktrace=always\n")
    write(r, "src/test/java/shop/SecurityConfigTest.java", """package shop;

class SecurityConfigTest {
    PasswordEncoder encoder() { return NoOpPasswordEncoder.getInstance(); }
}
""")
    # ASP.NET Core
    write(r, "Shop.Api.csproj", """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
</Project>
""")
    write(r, "Program.cs", """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins("https://shop.example").AllowCredentials()));
var app = builder.Build();
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/error");
}
app.Run();
""")
    write(r, "Data/OrderQueries.cs", """public class OrderQueries
{
    public List<Order> ByStatus(ShopDb db, string status) =>
        db.Orders.FromSql($"SELECT * FROM Orders WHERE Status = {status}").ToList();

    public IEnumerable<Order> Search(IDbConnection conn, string q) =>
        conn.Query<Order>("SELECT * FROM Orders WHERE Note LIKE @q", new { q = "%" + q + "%" });

    public string Greeting(string name) => $"Hello {name}";
}
""")
    write(r, "Pages/Orders/Detail.cshtml", """@page
<h1>@Model.Order.Title</h1>
<p>@Html.Raw("<br />")</p>
""")
    write(r, "appsettings.json", """{
  "ConnectionStrings": { "Shop": "Server=db;Database=shop;User Id=shop;Password=;" },
  "Payments": { "ClientSecret": "" }
}
""")
    write(r, "appsettings.Development.json", '{ "ConnectionStrings": { "Shop": "Server=localhost;Password=devpass;" } }\n')
    # Go
    write(r, "go.mod", "module example.com/shop\n\ngo 1.27\n\nrequire github.com/gin-gonic/gin v1.12.0\n")
    write(r, "cmd/api/main.go", """package main

import (
	"crypto/rand"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"time"

	"github.com/gin-gonic/gin"
)

func orders(c *gin.Context) {
	rows, _ := db.QueryContext(c, "SELECT * FROM orders WHERE status = $1", c.Query("status"))
	defer rows.Close()
	page := template.Must(template.New("x").Parse("<h1>{{.}}</h1>"))
	page.Execute(c.Writer, c.Query("q"))
}

func export(c *gin.Context) {
	exec.CommandContext(c, "zip", "/tmp/out.zip", c.Query("name")).Run()
	root, _ := os.OpenRoot("/srv/files")
	f, _ := root.Open(c.Query("file"))
	defer f.Close()
}

func resetToken() string { return rand.Text() }

func main() {
	r := gin.Default()
	r.SetTrustedProxies([]string{"10.0.0.1"})
	r.GET("/orders", orders)
	srv := &http.Server{Addr: ":8080", Handler: r, ReadHeaderTimeout: 5 * time.Second}
	srv.ListenAndServe()
}
""")
    write(r, "cmd/api/main_test.go", """package main

import "crypto/tls"

var testTLS = &tls.Config{InsecureSkipVerify: true}
""")
    # Firebase
    write(r, "firebase.json", '{ "firestore": { "rules": "firestore.rules" } }\n')
    write(r, "firestore.rules", """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read, update: if request.auth != null && request.auth.uid == resource.data.ownerId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId;
    }
    match /profiles/{userId} {
      allow read, write: if request.auth != null;
    }
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
""")
    write(r, "database.rules.json", '{ "rules": { "users": { "$uid": { ".read": "$uid === auth.uid", ".write": "$uid === auth.uid" } } } }\n')


def pay_vuln():
    """Payment webhooks (v3 part 3b): one unverified handler per provider, a Stripe event built without its
    signature, a handler whose check lives in another file, and two plain signature comparisons."""
    r = BASE / "pay-vuln"
    # Stripe: verified in lib/stripe.ts, used by one route, forgotten by the other (Low), plus the dev shortcut (High).
    write(r, "lib/stripe.ts", """import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export function verifyStripe(raw: string, header: string) {
  return stripe.webhooks.constructEvent(raw, header, process.env.STRIPE_WEBHOOK_SECRET!);
}
""")
    write(r, "app/api/stripe/webhook/route.ts", """import { verifyStripe } from '@/lib/stripe';
export async function POST(req: Request) {
  const event = verifyStripe(await req.text(), req.headers.get('stripe-signature') ?? '');
  if (event.type === 'checkout.session.completed') await markPaid(event.data.object);
  return new Response('ok');
}
""")
    write(r, "app/api/stripe/legacy/route.ts", """export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') await markPaid(event.data.object);
  return new Response('ok');
}
""")
    write(r, "src/dev-webhook.js", """const Stripe = require('stripe');
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
async function handle(raw) {
  return stripe.webhooks.constructEventWithoutVerification(raw);
}
module.exports = { handle };
""")
    write(r, "lib/stripe-manual.ts", """import crypto from 'node:crypto';
export function checkSig(signature: string, payload: string, secret: string) {
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return signature !== expected ? false : true;
}
""")
    # PayPal in Express, no call to verify-webhook-signature.
    write(r, "src/paypal.js", """const router = require('express').Router();
router.post('/paypal/webhook', async (req, res) => {
  if (req.body.event_type === 'PAYMENT.CAPTURE.COMPLETED') {
    await orders.markPaid(req.body.resource.custom_id);
  }
  res.sendStatus(200);
});
module.exports = router;
""")
    # Adyen in Laravel, no HMAC check.
    write(r, "app/Http/Controllers/AdyenWebhookController.php", """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
class AdyenWebhookController extends Controller
{
    public function __invoke(Request $request)
    {
        foreach ($request->input('notificationItems', []) as $wrap) {
            $item = $wrap['NotificationRequestItem'];
            if ($item['eventCode'] === 'AUTHORISATION' && $item['success'] === 'true') {
                Order::where('reference', $item['merchantReference'])->update(['paid' => true]);
            }
        }
        return response('[accepted]');
    }
}
""")
    # Razorpay in Flask, no X-Razorpay-Signature check.
    write(r, "payments/razorpay_hook.py", """from flask import Blueprint, request
bp = Blueprint("razorpay", __name__)
@bp.post("/razorpay/webhook")
def razorpay_webhook():
    event = request.get_json()
    if event["event"] == "payment.captured":
        mark_paid(event["payload"]["payment"]["entity"]["order_id"])
    return "", 200
""")
    # Midtrans in Laravel, no signature_key check and no status call.
    write(r, "app/Http/Controllers/MidtransController.php", """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
class MidtransController extends Controller
{
    public function notify(Request $request)
    {
        if ($request->transaction_status === 'settlement') {
            Order::where('code', $request->order_id)->update(['status' => 'paid']);
        }
        return response()->json(['ok' => true]);
    }
}
""")
    # Xendit in Gin, no x-callback-token check.
    write(r, "internal/xendit/callback.go", """package xendit

import "github.com/gin-gonic/gin"

type invoiceCallback struct {
	ExternalID string `json:"external_id"`
	Status     string `json:"status"`
}

func Callback(c *gin.Context) {
	var cb invoiceCallback
	if err := c.ShouldBindJSON(&cb); err != nil {
		c.Status(400)
		return
	}
	if cb.Status == "PAID" {
		markPaid(cb.ExternalID)
	}
	c.Status(200)
}
""")
    # A courier webhook with its own HMAC, compared with ==.
    write(r, "webhooks/shipping.py", """import hashlib, hmac, os
from flask import request
def shipping_update():
    expected = hmac.new(os.environ["COURIER_SECRET"].encode(), request.data, hashlib.sha256).hexdigest()
    if request.headers.get("X-Signature") == expected:
        save_tracking(request.get_json())
    return "", 204
""")
    # Tests may skip the check.
    write(r, "tests/test_razorpay.py", """def test_hook(client):
    client.post("/razorpay/webhook", json={"event": "payment.captured", "razorpay": 1})
    assert request.get_json() is None or True
""")


def pay_clean():
    """The verified versions of pay-vuln. Must give no finding."""
    r = BASE / "pay-clean"
    write(r, "app/api/stripe/webhook/route.ts", """import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const raw = await req.text();
  const signature = req.headers.get('stripe-signature');
  if (typeof signature !== 'string') return new Response('no signature', { status: 400 });
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(raw, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return new Response('bad signature', { status: 400 });
  }
  if (event.type === 'checkout.session.completed' && event.data.object.payment_status !== 'unpaid') {
    await markPaidOnce(event.id, event.data.object);
  }
  return new Response('ok');
}
""")
    write(r, "scripts/register-webhook.js", """const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
stripe.webhookEndpoints.create({ url: process.argv[2], enabled_events: ['checkout.session.completed'] });
""")
    write(r, "src/paypal.js", """const router = require('express').Router();
router.post('/paypal/webhook', async (req, res) => {
  const check = await paypalFetch('/v1/notifications/verify-webhook-signature', {
    auth_algo: req.get('paypal-auth-algo'),
    cert_url: req.get('paypal-cert-url'),
    transmission_id: req.get('paypal-transmission-id'),
    transmission_sig: req.get('paypal-transmission-sig'),
    transmission_time: req.get('paypal-transmission-time'),
    webhook_id: process.env.PAYPAL_WEBHOOK_ID,
    webhook_event: req.body,
  });
  if (check.verification_status !== 'SUCCESS') return res.sendStatus(400);
  if (req.body.event_type === 'PAYMENT.CAPTURE.COMPLETED') await orders.markPaidOnce(req.body.id, req.body.resource);
  res.sendStatus(200);
});
module.exports = router;
""")
    write(r, "app/Http/Controllers/AdyenWebhookController.php", """<?php
namespace App\\Http\\Controllers;
use Adyen\\Service\\Validator\\HmacSignature;
use Illuminate\\Http\\Request;
class AdyenWebhookController extends Controller
{
    public function __invoke(Request $request, HmacSignature $hmac)
    {
        foreach ($request->input('notificationItems', []) as $wrap) {
            $item = $wrap['NotificationRequestItem'];
            if (! $hmac->isValidNotificationHMAC(config('services.adyen.hmac_key'), $item)) {
                abort(401);
            }
            if ($item['eventCode'] === 'AUTHORISATION' && $item['success'] === 'true') {
                Order::markPaidOnce($item['pspReference'], $item['merchantReference']);
            }
        }
        return response('[accepted]');
    }
}
""")
    write(r, "payments/razorpay_hook.py", """import hashlib, hmac, os
from flask import Blueprint, abort, request
bp = Blueprint("razorpay", __name__)
@bp.post("/razorpay/webhook")
def razorpay_webhook():
    body = request.get_data()
    expected = hmac.new(os.environ["RAZORPAY_WEBHOOK_SECRET"].encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Razorpay-Signature", "")):
        abort(400)
    event = request.get_json()
    if event["event"] == "payment.captured":
        mark_paid_once(request.headers.get("x-razorpay-event-id"), event)
    return "", 200
""")
    write(r, "app/Http/Controllers/MidtransController.php", """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
class MidtransController extends Controller
{
    public function notify(Request $request)
    {
        $expected = hash('sha512', $request->order_id.$request->status_code.$request->gross_amount.config('services.midtrans.server_key'));
        if (! hash_equals($expected, (string) $request->signature_key)) {
            abort(403);
        }
        if ($request->transaction_status === 'settlement') {
            Order::markPaidOnce($request->order_id, $request->gross_amount);
        }
        return response()->json(['ok' => true]);
    }
}
""")
    write(r, "internal/xendit/callback.go", """package xendit

import (
	"crypto/subtle"
	"os"

	"github.com/gin-gonic/gin"
)

type invoiceCallback struct {
	ExternalID string `json:"external_id"`
	Status     string `json:"status"`
}

func Callback(c *gin.Context) {
	token := c.GetHeader("x-callback-token")
	if subtle.ConstantTimeCompare([]byte(token), []byte(os.Getenv("XENDIT_CALLBACK_TOKEN"))) != 1 {
		c.Status(401)
		return
	}
	var cb invoiceCallback
	if err := c.ShouldBindJSON(&cb); err != nil {
		c.Status(400)
		return
	}
	if cb.Status == "PAID" {
		markPaidOnce(cb.ExternalID)
	}
	c.Status(200)
}
""")
    # A check in its own file, imported by the route that uses it.
    write(r, "lib/razorpay-verify.js", """const crypto = require('node:crypto');
function verifyRazorpay(raw, signature) {
  const expected = crypto.createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET).update(raw).digest('hex');
  if (typeof signature !== 'string' || signature.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}
module.exports = { verifyRazorpay };
""")
    write(r, "src/razorpay-express.js", """const { verifyRazorpay } = require('../lib/razorpay-verify');
module.exports = (req, res) => {
  if (!verifyRazorpay(req.rawBody, req.get('x-razorpay-sig'))) return res.sendStatus(400);
  if (req.body.event === 'order.paid') markPaidOnce(req.body);
  res.sendStatus(200);
};
""")
    # A result about the signature, not the signature itself (lesson 67).
    write(r, "lib/SnapVerify.php", """<?php
function verifyNotification(string $data, string $signature, string $publicKey): bool
{
    $isSignatureVerified = openssl_verify($data, base64_decode($signature), $publicKey, OPENSSL_ALGO_SHA256);
    return $isSignatureVerified === 1;
}
""")
    write(r, "tests/webhook.test.js", """test('fake paid event', async () => {
  await post('/stripe', { type: 'checkout.session.completed' }, req.body);
  stripe.webhooks.constructEventWithoutVerification('{}');
});
""")


if __name__ == "__main__":
    if BASE.exists():
        remove_tree(BASE)
    laravel_vuln()
    next_vuln()
    next_clean()
    laravel_clean()
    laravel_edge()
    audit_fake()
    node_vuln()
    node_clean()
    py_vuln()
    py_clean()
    py_flask()
    wp_vuln()
    wp_clean()
    more_vuln()
    more_clean()
    pay_vuln()
    pay_clean()
    print("Fixtures ready in", BASE)
