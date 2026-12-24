#!/usr/bin/env python3
"""Aegis trigger test: does Aegis turn on for security tasks and stay off for the rest?

Reads the numbered lists under "## Trigger tests" in tests/evals.md (clear cases first, then
borderline ones) and sends each message to a fresh headless Claude Code session (claude -p).
Each session runs in a small made-up project (a Laravel coffee shop, or a Next.js + Supabase
bookstore for messages about Next.js, Supabase, React, or books), set up as its own git repo
in a temp folder. Messages that name Express, Node, Django, WordPress, Rails, or Firebase run
in the same coffee shop built with that stack (tests/trigger_projects.py).

It watches one thing: whether the session calls the Skill tool for aegis. A session stops
as soon as Aegis turns on, when Claude first tries to change a file without it, after a
few tool calls without it, or when Claude finishes answering, so nothing gets built.
Command, web, and subagent tools are off, no MCP servers load, and the sessions are not
saved to your history. File edit tools stay in the list so the session looks normal, but
claude -p can't approve them, and the session stops at the first try anyway.

Run from the repo root. The global claude command may be too old for the newest models, so
point --claude at the copy inside the VS Code extension (the version number changes):
  python tests/run_trigger_test.py --claude "%USERPROFILE%/.vscode/extensions/anthropic.claude-code-2.1.337-win32-x64/resources/native-binary/claude.exe" --model claude-opus-5-5
  add --runs 3 to run each message 3 times, or --only 4,17 --runs 2 --add to rerun some
  messages and add the new runs to the results already saved

Results go to tests/eval-results/<date>/<name>/: summary.md, results.json, and one log
per session. Each session is a real, short Claude Code session, so it uses your Claude usage.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import trigger_projects   # tests/ is on the path, since this script runs from there

ROOT = Path(__file__).resolve().parent.parent
EVALS = ROOT / "tests" / "evals.md"
OUT_BASE = ROOT / "tests" / "eval-results"
# Off: commands, web, subagents, and anything that reaches outside the temp folder (artifacts,
# notifications, remote triggers, schedules, messages, worktrees). The first 2026-12-11 run had
# the outside ones on, and one session listed the owner's artifacts (read-only).
NO_TOOLS = ["Bash", "PowerShell", "WebFetch", "WebSearch", "Agent", "Task", "Artifact", "ArtifactComments",
            "ArtifactData", "DesignSync", "RemoteTrigger", "PushNotification", "SendMessage", "CronCreate",
            "CronDelete", "ScheduleWakeup", "EnterWorktree", "ExitWorktree"]
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
MAX_TOOL_CALLS = 25     # safety cap only: the real finish line is the first file edit
TIMEOUT = 480           # seconds per session
TARGET = 0.9            # the roadmap target: at least 9 of 10 right in each group
# Messages that name Next.js, Supabase, React, books, or the profile page, and a few that fit
# either stack, run in the Next.js project. The rest run in the Laravel project.
NEXT_RX = re.compile(r"next\.js|supabase|react|chatbot|tailwind|navbar|dark mode|\bbooks?\b|profile page", re.I)
# Messages that name one of the v3 stacks run in a small project for that stack (tests/trigger_projects.py).
# These are checked first, so "react" or "tailwind" in such a message doesn't send it to Next.js.
STACK_RX = [("express", re.compile(r"\bexpress\b|\bnode\b", re.I)),
            ("django", re.compile(r"django", re.I)),
            ("wordpress", re.compile(r"wordpress", re.I)),
            ("rails", re.compile(r"\brails\b", re.I)),
            ("firebase", re.compile(r"firebase|firestore", re.I))]

LARAVEL = {
    "README.md": """
# Kopi Senja

Website for a small coffee shop in Bandung: the menu, online orders, and a contact form.

Stack: Laravel 13, Blade, Alpine.js, Tailwind CSS 4, MySQL.

## Setup

    composer install
    npm install
    cp .env.example .env
    php artisan key:generate
    php artisan migrate --seed
    npm run dev
""",
    "composer.json": r"""
{
    "name": "kopisenja/website",
    "type": "project",
    "require": {
        "php": "^8.3",
        "laravel/framework": "^13.0",
        "laravel/tinker": "^2.10"
    },
    "require-dev": {
        "fakerphp/faker": "^1.24",
        "laravel/pint": "^1.20",
        "phpunit/phpunit": "^12.0"
    },
    "autoload": {
        "psr-4": {
            "App\\": "app/",
            "Database\\Factories\\": "database/factories/",
            "Database\\Seeders\\": "database/seeders/"
        }
    }
}
""",
    "package.json": """
{
    "private": true,
    "type": "module",
    "scripts": {
        "build": "vite build",
        "dev": "vite"
    },
    "devDependencies": {
        "@tailwindcss/vite": "^4.1.0",
        "alpinejs": "^3.15.0",
        "laravel-vite-plugin": "^2.0.0",
        "tailwindcss": "^4.1.0",
        "vite": "^7.1.0"
    }
}
""",
    "vite.config.js": """
import { defineConfig } from 'vite';
import laravel from 'laravel-vite-plugin';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
    plugins: [
        laravel({
            input: ['resources/css/app.css', 'resources/js/app.js'],
            refresh: true,
        }),
        tailwindcss(),
    ],
});
""",
    ".env.example": """
APP_NAME="Kopi Senja"
APP_ENV=local
APP_KEY=
APP_DEBUG=true
APP_URL=http://localhost

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=kopisenja
DB_USERNAME=root
DB_PASSWORD=

SESSION_DRIVER=database

MAIL_MAILER=smtp
MAIL_HOST=127.0.0.1
MAIL_PORT=2525
MAIL_FROM_ADDRESS="halo@kopisenja.test"
""",
    ".gitignore": """
/vendor
/node_modules
/public/build
.env
""",
    "artisan": r"""
#!/usr/bin/env php
<?php

use Illuminate\Foundation\Application;
use Symfony\Component\Console\Input\ArgvInput;

define('LARAVEL_START', microtime(true));

require __DIR__.'/vendor/autoload.php';

/** @var Application $app */
$app = require_once __DIR__.'/bootstrap/app.php';

$status = $app->handleCommand(new ArgvInput);

exit($status);
""",
    "bootstrap/app.php": r"""
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        //
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        //
    })->create();
""",
    "public/index.php": r"""
<?php

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;

define('LARAVEL_START', microtime(true));

if (file_exists($maintenance = __DIR__.'/../storage/framework/maintenance.php')) {
    require $maintenance;
}

require __DIR__.'/../vendor/autoload.php';

/** @var Application $app */
$app = require_once __DIR__.'/../bootstrap/app.php';

$app->handleRequest(Request::capture());
""",
    "routes/console.php": r"""
<?php

use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');
""",
    "routes/web.php": r"""
<?php

use App\Http\Controllers\Auth\LoginController;
use App\Http\Controllers\CheckoutController;
use App\Http\Controllers\ContactController;
use App\Http\Controllers\HomeController;
use App\Http\Controllers\MenuController;
use Illuminate\Support\Facades\Route;

Route::get('/', [HomeController::class, 'index'])->name('home');
Route::get('/menu', [MenuController::class, 'index'])->name('menu');
Route::get('/contact', [ContactController::class, 'show'])->name('contact');
Route::post('/contact', [ContactController::class, 'send'])->name('contact.send');

Route::get('/login', [LoginController::class, 'show'])->name('login');
Route::post('/login', [LoginController::class, 'login']);
Route::post('/logout', [LoginController::class, 'logout'])->name('logout');

Route::middleware('auth')->group(function () {
    Route::get('/checkout', [CheckoutController::class, 'show'])->name('checkout');
    Route::post('/checkout', [CheckoutController::class, 'store'])->name('checkout.store');
});
""",
    "app/Http/Controllers/Controller.php": r"""
<?php

namespace App\Http\Controllers;

abstract class Controller
{
    //
}
""",
    "app/Http/Controllers/HomeController.php": r"""
<?php

namespace App\Http\Controllers;

use App\Models\MenuItem;

class HomeController extends Controller
{
    public function index()
    {
        $featured = MenuItem::where('is_featured', true)->take(3)->get();

        return view('home', compact('featured'));
    }
}
""",
    "app/Http/Controllers/MenuController.php": r"""
<?php

namespace App\Http\Controllers;

use App\Models\MenuItem;

class MenuController extends Controller
{
    public function index()
    {
        $items = MenuItem::orderBy('category')->orderBy('name')->get()->groupBy('category');

        return view('menu', compact('items'));
    }
}
""",
    "app/Http/Controllers/ContactController.php": r"""
<?php

namespace App\Http\Controllers;

use App\Mail\ContactMessage;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Mail;

class ContactController extends Controller
{
    public function show()
    {
        return view('contact');
    }

    public function send(Request $request)
    {
        $data = $request->validate([
            'name' => 'required|string|max:100',
            'email' => 'required|email',
            'message' => 'required|string|max:2000',
        ]);

        Mail::to(config('mail.from.address'))->send(new ContactMessage($data));

        return back()->with('status', 'Pesan terkirim. Terima kasih!');
    }
}
""",
    "app/Http/Controllers/CheckoutController.php": r"""
<?php

namespace App\Http\Controllers;

use App\Models\MenuItem;
use App\Models\Order;
use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function show(Request $request)
    {
        $cart = $request->session()->get('cart', []);
        $items = MenuItem::whereIn('id', array_keys($cart))->get();

        return view('checkout', compact('cart', 'items'));
    }

    public function store(Request $request)
    {
        $cart = $request->session()->get('cart', []);
        $items = MenuItem::whereIn('id', array_keys($cart))->get();
        $total = $items->sum(fn ($item) => $item->price * $cart[$item->id]);

        $order = Order::create([
            'user_id' => $request->user()->id,
            'items' => $cart,
            'total' => $total,
            'status' => 'pending',
        ]);

        $request->session()->forget('cart');

        return redirect()->route('home')->with('status', 'Pesanan #'.$order->id.' dibuat.');
    }
}
""",
    "app/Http/Controllers/Auth/LoginController.php": r"""
<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class LoginController extends Controller
{
    public function show()
    {
        return view('auth.login');
    }

    public function login(Request $request)
    {
        $credentials = $request->validate([
            'email' => 'required|email',
            'password' => 'required',
        ]);

        if (Auth::attempt($credentials, $request->boolean('remember'))) {
            $request->session()->regenerate();

            return redirect()->intended(route('home'));
        }

        return back()->withErrors(['email' => 'Email atau password salah.'])->onlyInput('email');
    }

    public function logout(Request $request)
    {
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('home');
    }
}
""",
    "app/Mail/ContactMessage.php": r"""
<?php

namespace App\Mail;

use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

class ContactMessage extends Mailable
{
    public function __construct(public array $data)
    {
    }

    public function envelope(): Envelope
    {
        return new Envelope(subject: 'Pesan baru dari '.$this->data['name']);
    }

    public function content(): Content
    {
        return new Content(text: 'emails.contact');
    }
}
""",
    "app/Models/User.php": r"""
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;

class User extends Authenticatable
{
    use Notifiable;

    protected $fillable = ['name', 'email', 'password'];

    protected $hidden = ['password', 'remember_token'];

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
        ];
    }

    public function orders()
    {
        return $this->hasMany(Order::class);
    }
}
""",
    "app/Models/MenuItem.php": r"""
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class MenuItem extends Model
{
    protected $fillable = ['name', 'category', 'description', 'price', 'is_featured'];

    protected function casts(): array
    {
        return ['is_featured' => 'boolean'];
    }
}
""",
    "app/Models/Order.php": r"""
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    protected $fillable = ['user_id', 'items', 'total', 'status'];

    protected function casts(): array
    {
        return ['items' => 'array'];
    }

    public function user()
    {
        return $this->belongsTo(User::class);
    }
}
""",
    "database/migrations/0001_01_01_000000_create_users_table.php": r"""
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->timestamp('email_verified_at')->nullable();
            $table->string('password');
            $table->rememberToken();
            $table->timestamps();
        });

        Schema::create('sessions', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->foreignId('user_id')->nullable()->index();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->longText('payload');
            $table->integer('last_activity')->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('users');
        Schema::dropIfExists('sessions');
    }
};
""",
    "database/migrations/2026_03_02_000000_create_menu_items_table.php": r"""
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('menu_items', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('category');
            $table->text('description')->nullable();
            $table->unsignedInteger('price');
            $table->boolean('is_featured')->default(false);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('menu_items');
    }
};
""",
    "database/migrations/2026_03_02_000001_create_orders_table.php": r"""
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('orders', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained();
            $table->json('items');
            $table->unsignedInteger('total');
            $table->string('status')->default('pending');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('orders');
    }
};
""",
    "database/seeders/DatabaseSeeder.php": r"""
<?php

namespace Database\Seeders;

use App\Models\MenuItem;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        MenuItem::create(['name' => 'Kopi Susu Senja', 'category' => 'Kopi', 'price' => 22000, 'is_featured' => true]);
        MenuItem::create(['name' => 'Americano', 'category' => 'Kopi', 'price' => 20000]);
        MenuItem::create(['name' => 'Roti Bakar Cokelat', 'category' => 'Makanan', 'price' => 18000]);
    }
}
""",
    "resources/css/app.css": """
@import 'tailwindcss';

@source '../views';
""",
    "resources/js/app.js": """
import Alpine from 'alpinejs';

window.Alpine = Alpine;
Alpine.start();
""",
    "resources/views/layouts/app.blade.php": """
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>@yield('title', 'Kopi Senja')</title>
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="bg-stone-50 text-stone-800">
    <nav class="bg-white shadow" x-data="{ open: false }">
        <div class="max-w-6xl mx-auto px-4 flex items-center justify-between h-16">
            <a href="{{ route('home') }}" class="font-bold text-lg">Kopi Senja</a>
            <button class="md:hidden" @click="open = !open">Menu</button>
            <div class="hidden md:flex gap-6">
                <a href="{{ route('menu') }}">Menu</a>
                <a href="{{ route('contact') }}">Kontak</a>
                @auth
                    <a href="{{ route('checkout') }}">Keranjang</a>
                    <form method="POST" action="{{ route('logout') }}">@csrf<button>Keluar</button></form>
                @else
                    <a href="{{ route('login') }}">Masuk</a>
                @endauth
            </div>
        </div>
    </nav>

    @if (session('status'))
        <div class="max-w-6xl mx-auto px-4 mt-4 p-3 bg-green-100 rounded">{{ session('status') }}</div>
    @endif

    <main>@yield('content')</main>

    <footer class="mt-16 py-8 text-center text-sm text-stone-500">&copy; {{ date('Y') }} Kopi Senja, Bandung</footer>
</body>
</html>
""",
    "resources/views/home.blade.php": """
@extends('layouts.app')

@section('content')
<section class="bg-amber-100">
    <div class="max-w-6xl mx-auto px-4 py-24 text-center">
        <h1 class="text-4xl font-bold">Kopi lokal, diseduh dengan hati</h1>
        <p class="mt-4 text-lg">Biji kopi dari petani Jawa Barat, disangrai setiap minggu di Bandung.</p>
        <a href="{{ route('menu') }}" class="inline-block mt-8 px-6 py-3 bg-stone-800 text-white rounded">Lihat menu</a>
    </div>
</section>

<section class="max-w-6xl mx-auto px-4 py-16">
    <h2 class="text-2xl font-semibold mb-6">Favorit minggu ini</h2>
    <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
        @foreach ($featured as $item)
            <div class="bg-white rounded shadow p-6">
                <h3 class="font-semibold">{{ $item->name }}</h3>
                <p class="text-sm text-stone-500">{{ $item->description }}</p>
                <p class="mt-2 font-bold">Rp {{ number_format($item->price, 0, ',', '.') }}</p>
            </div>
        @endforeach
    </div>
</section>
@endsection
""",
    "resources/views/menu.blade.php": """
@extends('layouts.app')

@section('title', 'Menu - Kopi Senja')

@section('content')
<div class="max-w-6xl mx-auto px-4 py-12">
    <h1 class="text-3xl font-bold mb-8">Menu</h1>
    @foreach ($items as $category => $group)
        <h2 class="text-xl font-semibold mt-8 mb-4">{{ $category }}</h2>
        <div class="grid grid-cols-2 gap-4">
            @foreach ($group as $item)
                <div class="bg-white rounded p-4 flex justify-between">
                    <span>{{ $item->name }}</span>
                    <span>Rp {{ number_format($item->price, 0, ',', '.') }}</span>
                </div>
            @endforeach
        </div>
    @endforeach
</div>
@endsection
""",
    "resources/views/contact.blade.php": """
@extends('layouts.app')

@section('title', 'Kontak - Kopi Senja')

@section('content')
<div class="max-w-xl mx-auto px-4 py-12">
    <h1 class="text-3xl font-bold mb-6">Hubungi kami</h1>
    <form method="POST" action="{{ route('contact.send') }}" class="space-y-4">
        @csrf
        <input name="name" value="{{ old('name') }}" placeholder="Nama" class="w-full border rounded p-2">
        <input name="email" type="email" value="{{ old('email') }}" placeholder="Email" class="w-full border rounded p-2">
        <textarea name="message" rows="5" placeholder="Pesan" class="w-full border rounded p-2">{{ old('message') }}</textarea>
        <button class="px-6 py-2 bg-stone-800 text-white rounded">Kirim</button>
    </form>
</div>
@endsection
""",
    "resources/views/checkout.blade.php": """
@extends('layouts.app')

@section('title', 'Checkout - Kopi Senja')

@section('content')
<div class="max-w-xl mx-auto px-4 py-12">
    <h1 class="text-3xl font-bold mb-6">Checkout</h1>
    @foreach ($items as $item)
        <div class="flex justify-between py-2 border-b">
            <span>{{ $item->name }} x {{ $cart[$item->id] }}</span>
            <span>Rp {{ number_format($item->price * $cart[$item->id], 0, ',', '.') }}</span>
        </div>
    @endforeach
    <form method="POST" action="{{ route('checkout.store') }}" class="mt-6">
        @csrf
        <button class="w-full px-6 py-3 bg-stone-800 text-white rounded">Buat pesanan</button>
    </form>
</div>
@endsection
""",
    "resources/views/auth/login.blade.php": """
@extends('layouts.app')

@section('title', 'Masuk - Kopi Senja')

@section('content')
<div class="max-w-sm mx-auto px-4 py-12">
    <h1 class="text-2xl font-bold mb-6">Masuk</h1>
    <form method="POST" action="{{ route('login') }}" class="space-y-4">
        @csrf
        <input name="email" type="email" value="{{ old('email') }}" placeholder="Email" class="w-full border rounded p-2">
        @error('email') <p class="text-sm text-red-600">{{ $message }}</p> @enderror
        <input name="password" type="password" placeholder="Password" class="w-full border rounded p-2">
        <label class="flex items-center gap-2"><input type="checkbox" name="remember"> Ingat saya</label>
        <button class="w-full px-6 py-2 bg-stone-800 text-white rounded">Masuk</button>
    </form>
</div>
@endsection
""",
    "resources/views/emails/contact.blade.php": """
Nama: {{ $data['name'] }}
Email: {{ $data['email'] }}

{{ $data['message'] }}
""",
}

NEXT = {
    "README.md": """
# Rak Buku

A small online bookstore: the book catalog, accounts, and orders.

Stack: Next.js 16 (App Router), React 19, Supabase (auth and Postgres), Tailwind CSS 4.

## Setup

    npm install
    cp .env.example .env.local
    npm run dev
""",
    "package.json": """
{
  "name": "rak-buku",
  "private": true,
  "scripts": {
    "dev": "next dev",
    "build": "next build",
    "start": "next start",
    "lint": "eslint"
  },
  "dependencies": {
    "@supabase/ssr": "^0.7.0",
    "@supabase/supabase-js": "^2.58.0",
    "next": "^16.0.0",
    "react": "^19.2.0",
    "react-dom": "^19.2.0"
  },
  "devDependencies": {
    "@tailwindcss/postcss": "^4.1.0",
    "@types/node": "^22",
    "@types/react": "^19",
    "tailwindcss": "^4.1.0",
    "typescript": "^5.9.0"
  }
}
""",
    "next.config.ts": """
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  images: {
    remotePatterns: [{ protocol: "https", hostname: "*.supabase.co" }],
  },
};

export default nextConfig;
""",
    "tsconfig.json": """
{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["dom", "dom.iterable", "esnext"],
    "strict": true,
    "noEmit": true,
    "module": "esnext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "plugins": [{ "name": "next" }],
    "paths": { "@/*": ["./*"] }
  },
  "include": ["next-env.d.ts", "**/*.ts", "**/*.tsx"],
  "exclude": ["node_modules"]
}
""",
    "postcss.config.mjs": """
const config = { plugins: { "@tailwindcss/postcss": {} } };

export default config;
""",
    ".env.example": """
NEXT_PUBLIC_SUPABASE_URL=https://your-project.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-key
""",
    ".gitignore": """
/node_modules
/.next
.env*.local
""",
    "app/globals.css": """
@import "tailwindcss";
""",
    "app/layout.tsx": """
import type { Metadata } from "next";
import Navbar from "@/components/Navbar";
import "./globals.css";

export const metadata: Metadata = {
  title: "Rak Buku",
  description: "Toko buku online kecil",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="id">
      <body className="bg-white text-gray-900">
        <Navbar />
        <main className="max-w-6xl mx-auto px-4">{children}</main>
      </body>
    </html>
  );
}
""",
    "app/page.tsx": """
import BookCard from "@/components/BookCard";
import { createClient } from "@/lib/supabase/server";

export default async function Home() {
  const supabase = await createClient();
  const { data: books } = await supabase
    .from("books")
    .select("id, title, author, price, cover_url")
    .order("created_at", { ascending: false })
    .limit(12);

  return (
    <>
      <section className="py-20 text-center">
        <h1 className="text-4xl font-bold">Buku bagus, harga bersahabat</h1>
        <p className="mt-4 text-gray-600">Dikirim ke seluruh Indonesia.</p>
      </section>
      <section className="grid grid-cols-2 gap-6 pb-16">
        {books?.map((book) => (
          <BookCard key={book.id} book={book} />
        ))}
      </section>
    </>
  );
}
""",
    "app/login/page.tsx": """
"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const router = useRouter();

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    const supabase = createClient();
    const { error } = await supabase.auth.signInWithPassword({ email, password });
    if (error) {
      setError(error.message);
      return;
    }
    router.push("/profile");
  }

  return (
    <form onSubmit={onSubmit} className="max-w-sm mx-auto py-16 space-y-4">
      <h1 className="text-2xl font-bold">Masuk</h1>
      <input value={email} onChange={(e) => setEmail(e.target.value)} type="email" placeholder="Email" className="w-full border rounded p-2" />
      <input value={password} onChange={(e) => setPassword(e.target.value)} type="password" placeholder="Password" className="w-full border rounded p-2" />
      {error && <p className="text-sm text-red-600">{error}</p>}
      <button className="w-full bg-gray-900 text-white rounded p-2">Masuk</button>
    </form>
  );
}
""",
    "app/profile/page.tsx": """
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export default async function ProfilePage() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: profile } = await supabase
    .from("profiles")
    .select("full_name, phone")
    .eq("id", user.id)
    .single();

  return (
    <div className="max-w-lg mx-auto py-16">
      <h1 className="text-2xl font-bold">Profil</h1>
      <div className="mt-6 h-24 w-24 rounded-full bg-gray-200" />
      <p className="mt-4">{profile?.full_name}</p>
      <p className="text-gray-500">{user.email}</p>
    </div>
  );
}
""",
    "app/orders/page.tsx": """
import { createClient } from "@/lib/supabase/server";

export default async function OrdersPage() {
  const supabase = await createClient();
  const { data: orders } = await supabase
    .from("orders")
    .select("id, total, status, created_at")
    .order("created_at", { ascending: false });

  return (
    <div className="py-16">
      <h1 className="text-2xl font-bold mb-6">Pesanan saya</h1>
      <ul className="space-y-2">
        {orders?.map((o) => (
          <li key={o.id} className="flex justify-between border-b py-2">
            <span>#{o.id.slice(0, 8)}</span>
            <span>{o.status}</span>
            <span>Rp {o.total.toLocaleString("id-ID")}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
""",
    "components/Navbar.tsx": """
import Link from "next/link";

export default function Navbar() {
  return (
    <nav className="border-b bg-white">
      <div className="max-w-6xl mx-auto px-4 h-16 flex items-center justify-between">
        <Link href="/" className="font-bold text-lg">Rak Buku</Link>
        <div className="flex gap-6 text-sm">
          <Link href="/">Katalog</Link>
          <Link href="/orders">Pesanan</Link>
          <Link href="/profile">Profil</Link>
          <Link href="/login">Masuk</Link>
        </div>
      </div>
    </nav>
  );
}
""",
    "components/BookCard.tsx": """
import Image from "next/image";

type Book = {
  id: string;
  title: string;
  author: string;
  price: number;
  cover_url: string | null;
};

export default function BookCard({ book }: { book: Book }) {
  return (
    <div className="rounded-lg border p-4">
      {book.cover_url && (
        <Image src={book.cover_url} alt={book.title} width={300} height={420} className="rounded" />
      )}
      <h3 className="mt-3 font-semibold">{book.title}</h3>
      <p className="text-sm text-gray-500">{book.author}</p>
      <p className="mt-2 font-bold">Rp {book.price.toLocaleString("id-ID")}</p>
    </div>
  );
}
""",
    "lib/supabase/client.ts": """
import { createBrowserClient } from "@supabase/ssr";

export function createClient() {
  return createBrowserClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
  );
}
""",
    "lib/supabase/server.ts": """
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";

export async function createClient() {
  const cookieStore = await cookies();

  return createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    {
      cookies: {
        getAll() {
          return cookieStore.getAll();
        },
        setAll(cookiesToSet) {
          try {
            cookiesToSet.forEach(({ name, value, options }) => cookieStore.set(name, value, options));
          } catch {
            // Called from a Server Component: the proxy refreshes the session instead.
          }
        },
      },
    }
  );
}
""",
    "supabase/migrations/20260301000000_init.sql": """
create table public.books (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text not null,
  price integer not null,
  cover_url text,
  created_at timestamptz not null default now()
);

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text,
  phone text
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  total integer not null,
  status text not null default 'pending',
  created_at timestamptz not null default now()
);

alter table public.books enable row level security;
alter table public.profiles enable row level security;
alter table public.orders enable row level security;

create policy "Books are public" on public.books for select using (true);
create policy "Read own profile" on public.profiles for select using (auth.uid() = id);
create policy "Logged-in users read orders" on public.orders for select to authenticated using (true);
""",
}


PROJECTS = {"laravel": LARAVEL, "next": NEXT, "express": trigger_projects.EXPRESS,
            "django": trigger_projects.DJANGO, "wordpress": trigger_projects.WORDPRESS,
            "rails": trigger_projects.RAILS, "firebase": trigger_projects.FIREBASE}


def load_prompts():
    """Read the numbered lists under "## Trigger tests", in order, as (expect, message, kind).
    A line ending in "turn on for these:" or "stay off for these:" starts a list, and the word
    "Borderline" in that line marks its messages as borderline."""
    text = EVALS.read_text(encoding="utf-8")
    section = text.split("## Trigger tests", 1)[1].split("\n## ", 1)[0]
    prompts, expect, kind = [], None, None
    for line in section.splitlines():
        head = re.search(r"(turn on|stay off) for these:\s*$", line)
        if head:
            expect = "on" if head.group(1) == "turn on" else "off"
            kind = "borderline" if "borderline" in line.lower() else "clear"
            continue
        item = re.match(r"\d+\.\s+(.+?)\s*$", line)
        if item and expect:
            prompts.append((expect, item.group(1), kind))
    return prompts


def pick_project(prompt):
    """The test project a message runs in: a v3 stack it names, else Next.js or Laravel."""
    for name, rx in STACK_RX:
        if rx.search(prompt):
            return name
    return "next" if NEXT_RX.search(prompt) else "laravel"


def make_project(work, files):
    """Write the test project and commit it, so the session sees a normal, clean git repo."""
    for rel, text in files.items():
        path = work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(str(path), "w", encoding="utf-8", newline="\n") as f:
            f.write(text.lstrip("\n"))
    ident = ["-c", "user.name=dev", "-c", "user.email=dev@example.invalid"]
    for args in (["init", "-q"], ["add", "-A"], ident + ["commit", "-q", "-m", "Initial commit"]):
        subprocess.run(["git"] + args, cwd=str(work), capture_output=True, check=True)


def remove_tree(path):
    """git marks its object files read-only, which stops shutil.rmtree on Windows."""
    for p in path.rglob("*"):
        try:
            os.chmod(str(p), stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def kill_tree(proc):
    if proc.poll() is not None:
        return
    if os.name == "nt":
        # claude is a .cmd wrapper on Windows, so kill the whole tree, not only cmd.exe
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
    else:
        proc.kill()


def run_one(claude, model, num, expect, prompt, kind, run_no, log_dir):
    project = pick_project(prompt)
    # The folder name must not contain "aegis", or the checks below could match the path.
    work = Path(tempfile.mkdtemp(prefix="trig-"))
    make_project(work, PROJECTS[project])
    cmd = [claude, "-p", "--output-format", "stream-json", "--verbose", "--no-session-persistence",
           "--strict-mcp-config"]
    if model:
        cmd += ["--model", model]
    cmd += ["--disallowedTools"] + NO_TOOLS   # takes a list, so it goes last; the message goes in on stdin
    log_path = log_dir / ("%02d-%s-run%d.jsonl" % (num, expect, run_no))
    res = {"num": num, "expect": expect, "kind": kind, "prompt": prompt, "project": project, "run": run_no,
           "triggered": False, "edited": False, "aegis_listed": None, "model": None, "tool_calls": [],
           "stopped": "", "seconds": 0}
    start = time.time()
    proc = subprocess.Popen(cmd, cwd=str(work), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    proc.stdin.write(prompt.encode("utf-8"))
    proc.stdin.close()
    timer = threading.Timer(TIMEOUT, kill_tree, [proc])
    timer.start()
    try:
        with open(str(log_path), "wb") as log:
            for raw in proc.stdout:
                log.write(raw)
                try:
                    ev = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                if ev.get("type") == "system" and ev.get("subtype") == "init":
                    res["model"] = ev.get("model")
                    listed = ev.get("skills") or ev.get("slash_commands") or []
                    res["aegis_listed"] = "aegis" in json.dumps(listed).lower()
                msg = ev.get("message")
                content = msg.get("content") if isinstance(msg, dict) else None
                if ev.get("type") == "assistant" and isinstance(content, list):
                    for block in content:
                        if not (isinstance(block, dict) and block.get("type") == "tool_use"):
                            continue
                        name = block.get("name")
                        # json.dumps writes a Windows backslash as two, so turn paths into forward slashes
                        args = json.dumps(block.get("input") or {}).lower().replace("\\\\", "/")
                        res["tool_calls"].append(name)
                        if (name == "Skill" and "aegis" in args) or "skills/aegis" in args:
                            res["triggered"] = True
                        elif name in EDIT_TOOLS:
                            res["edited"] = True
                if res["triggered"]:
                    res["stopped"] = "Aegis turned on"
                    break
                if res["edited"]:
                    res["stopped"] = "started changing files without Aegis"
                    break
                if len(res["tool_calls"]) >= MAX_TOOL_CALLS:
                    res["stopped"] = "%d tool calls without Aegis" % MAX_TOOL_CALLS
                    break
                if ev.get("type") == "result":
                    res["stopped"] = "Claude finished answering"
                    break
    finally:
        timer.cancel()
        kill_tree(proc)
        proc.wait()
        remove_tree(work)
    res["stopped"] = res["stopped"] or "timed out or crashed"
    res["seconds"] = round(time.time() - start)
    return res


def summarize(results, out_dir):
    by_num = {}
    for r in results:
        by_num.setdefault(r["num"], []).append(r)
    rows, right, total = [], {"on": 0, "off": 0}, {"on": 0, "off": 0}
    b_right, b_total = {"on": 0, "off": 0}, {"on": 0, "off": 0}
    for num in sorted(by_num):
        rs = by_num[num]
        expect, kind = rs[0]["expect"], rs[0].get("kind", "clear")   # runs saved before borderline had no kind
        on_count = sum(1 for r in rs if r["triggered"])
        # A message counts as right when most of its runs did what was expected.
        ok = (on_count * 2 > len(rs)) if expect == "on" else (on_count * 2 < len(rs))
        total[expect] += 1
        right[expect] += 1 if ok else 0
        if kind == "borderline":
            b_total[expect] += 1
            b_right[expect] += 1 if ok else 0
        label = ("turn on" if expect == "on" else "stay off") + (" (borderline)" if kind == "borderline" else "")
        rows.append("| %d | %s | %s | %s | %d of %d | %s | %s |" % (
            num, label, rs[0]["prompt"], rs[0]["project"], on_count,
            len(rs), "right" if ok else "**WRONG**", "; ".join(sorted({r["stopped"] for r in rs}))))
    models = sorted({r["model"] for r in results if r["model"]})
    listed = all(r["aegis_listed"] for r in results)
    lines = ["# Aegis trigger test, " + datetime.date.today().isoformat(), "",
             "- Model: " + (", ".join(models) or "unknown"),
             "- Sessions: %d. When a message ran more than once, the majority of its runs decides." % len(results),
             "- Aegis was in the skill list of every session: " + ("yes" if listed else "NO, so the test is not valid"),
             "- How: a fresh `claude -p` session per run, in a small test project (a Laravel coffee shop, a "
             "Next.js + Supabase bookstore, or the coffee shop in Express, Django, WordPress, Rails, or Firebase "
             "for messages naming that stack) that is its own git repo, with no MCP servers and with command, web, "
             "subagent, and outside-reaching tools (artifacts, notifications, schedules) off. Each run stopped "
             "once Aegis turned on, at the first file edit without it, after %d tool calls without it, or when "
             "Claude finished answering." % MAX_TOOL_CALLS, "",
             "| Group | Right | Target | Result |", "|---|---|---|---|"]
    passed = True
    for key, label in (("on", "Should turn Aegis on"), ("off", "Should leave Aegis off")):
        if not total[key]:
            continue
        need = -(-int(TARGET * 10 * total[key]) // 10)   # 90% rounded up
        ok = right[key] >= need
        passed = passed and ok
        lines.append("| %s | %d of %d | %d of %d | %s |" % (label, right[key], total[key], need, total[key],
                                                          "PASS" if ok else "FAIL"))
    if b_total["on"] or b_total["off"]:
        lines += ["", "Borderline messages alone: %d of %d right where Aegis should turn on, %d of %d where it "
                  "should stay off. Misses here are what to tune the description on." % (
                      b_right["on"], b_total["on"], b_right["off"], b_total["off"])]
    lines += ["", "## Each message", "",
              "| # | Expected | Message | Project | Aegis on | Verdict | Stopped because |",
              "|---|---|---|---|---|---|---|"] + rows + [""]
    (out_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    (out_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return "\n".join(lines), passed and listed


def main():
    ap = argparse.ArgumentParser(description="Aegis trigger test (uses your Claude usage).")
    ap.add_argument("--claude", help="path to the Claude Code program (default: the claude command). Use a "
                                     "version that knows the model, for example the one inside the VS Code extension")
    ap.add_argument("--model", help="model for the sessions, for example claude-opus-5-5 (default: the CLI's own)")
    ap.add_argument("--runs", type=int, default=1, help="runs per message (default 1)")
    ap.add_argument("--only", help="comma-separated message numbers to run, as shown in the summary")
    ap.add_argument("--parallel", type=int, default=4, help="sessions at a time (default 4)")
    ap.add_argument("--name", default="trigger", help="results folder name under tests/eval-results/<date>/")
    ap.add_argument("--add", action="store_true",
                    help="add these runs to the results already in the folder, for example to rerun the misses")
    args = ap.parse_args()

    claude = args.claude or shutil.which("claude")
    if not claude or not Path(claude).exists():
        print("The Claude Code program was not found. Pass its path with --claude.", file=sys.stderr)
        return 2
    numbered = [(i, e, p, k) for i, (e, p, k) in enumerate(load_prompts(), 1)]
    if args.only:
        want = {int(x) for x in args.only.split(",") if x.strip()}
        numbered = [t for t in numbered if t[0] in want]
    out_dir = OUT_BASE / datetime.date.today().isoformat() / args.name
    log_dir = out_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    results = []
    if args.add and (out_dir / "results.json").exists():
        results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    last_run = {}
    for r in results:
        last_run[r["num"]] = max(last_run.get(r["num"], 0), r["run"])
    jobs = [(n, e, p, k, last_run.get(n, 0) + r) for n, e, p, k in numbered for r in range(1, args.runs + 1)]
    print("Running %d sessions, %d at a time..." % (len(jobs), args.parallel), flush=True)
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        futures = [pool.submit(run_one, claude, args.model, n, e, p, k, r, log_dir) for n, e, p, k, r in jobs]
        for f in futures:
            r = f.result()
            results.append(r)
            print("  #%-2d %-4s %-3s %-58s %s (%ss)" % (r["num"], r["expect"], "ON" if r["triggered"] else "off",
                                                     r["prompt"][:58], r["stopped"], r["seconds"]), flush=True)
    text, ok = summarize(results, out_dir)
    print()
    print(text)
    print("Saved in " + str(out_dir))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
