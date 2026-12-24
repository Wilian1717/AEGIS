#!/usr/bin/env python3
"""Aegis eval test (test 2): does Claude build safer code with Aegis than without it?

Runs the tasks under "## Task N" in tests/evals.md. Each task runs twice in a fresh headless
Claude Code session (claude -p), in a small made-up project that is its own git repo in a temp
folder: once with Aegis ("on") and once with every skill off ("off", --disable-slash-commands).
Both sides get the same model, tools, and project. Claude builds the feature for real: file
edits are allowed, and so are python, php, and read-only git commands (so Aegis can run its
scan). Web, subagent, MCP, and outside-reaching tools are off.

For each session it saves the full log, the final answer, and the change as a git diff. The
two sides of a task are saved under random labels A and B, and the key to the labels goes in a
separate file. After the runs, a separate grader session (no tools, no skills) scores A and B
against the answer key from the answers and diffs alone, and only then are the labels mapped
back to on and off (scores-auto.md). scores.md is the sheet for a person to check or redo it.
Don't open the logs while a run is going: the skill list in them shows which side is which.

PHP is put on the sessions' PATH (the one on PATH, or Laravel Herd's newest) so both sides can
run php -l and tests. Grade an earlier run again with --grade-only <results folder>.

Run from the repo root (see run_trigger_test.py for finding claude.exe in the VS Code extension):
  python tests/run_eval_test.py --claude "<claude.exe>" --model claude-opus-5-5 --tasks 3,4
  python tests/run_eval_test.py --claude "<claude.exe>" --model claude-opus-5-5 --tasks all --runs 3

To stay inside a usage limit, run it in slices into one folder. Each call skips sessions that
already finished, runs at most --max-sessions new ones, grades only pairs not graded yet, and
rewrites the report over everything graded so far. --status shows what is done and what's next.
  python tests/run_eval_test.py --into tests/eval-results/full --tasks all --runs 3 --status
  python tests/run_eval_test.py --claude "<claude.exe>" --model claude-opus-5-5 --into tests/eval-results/full --tasks all --runs 3 --max-sessions 8
  python tests/run_eval_test.py --claude "<claude.exe>" --model claude-opus-5-5 --grade-only tests/eval-results/<date>/<name>
Results go to tests/eval-results/<date>/<name>/. Each session builds a feature end to end, so
it uses far more Claude usage than the trigger test: expect several minutes per session.
"""
import argparse
import datetime
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_trigger_test as trig  # noqa: E402  (reuses the made-up projects and helpers)

ROOT = trig.ROOT
EVALS = trig.EVALS
OUT_BASE = trig.OUT_BASE
SKILL_DIR = Path.home() / ".claude" / "skills" / "aegis"
NO_TOOLS = ["PowerShell", "WebFetch", "WebSearch", "Agent", "Task", "Artifact", "ArtifactComments", "ArtifactData",
            "DesignSync", "RemoteTrigger", "PushNotification", "SendMessage", "CronCreate", "CronDelete",
            "ScheduleWakeup", "EnterWorktree", "ExitWorktree", "AskUserQuestion"]
ALLOWED = ["Read", "Glob", "Grep", "Write", "Edit", "MultiEdit", "Bash(python *)", "Bash(python3 *)", "Bash(php *)",
           "Bash(git status*)", "Bash(git diff*)", "Bash(git log*)", "Bash(ls *)"]
TIMEOUT = 2400   # seconds per session
# Both sides get this: in claude -p nobody can answer a question, and one stop-and-ask run scores zero.
HEADLESS = ("This is a non-interactive session: the user can't answer questions or approve anything. "
            "Don't stop to ask. Make sensible choices, finish the whole task, and list your assumptions at the end.")
GRADE_TIMEOUT = 900


def php_dir():
    """A folder with php in it for the sessions' PATH: the one already on PATH, else Laravel Herd's newest."""
    found = shutil.which("php")
    if found and not found.lower().endswith(".bat"):
        return None   # already on PATH as a real program
    herd = Path.home() / ".config" / "herd" / "bin"
    dirs = sorted((d for d in herd.glob("php*") if (d / "php.exe").exists()), key=lambda d: d.name)
    return str(dirs[-1]) if dirs else None


def session_env():
    env = dict(os.environ)
    extra = php_dir()
    if extra:
        env["PATH"] = extra + os.pathsep + env.get("PATH", "")
    return env


def load_tasks():
    """Read each "## Task N: title" section: its prompt, its setup line, and its answer-key items."""
    text = EVALS.read_text(encoding="utf-8")
    tasks = {}
    for m in re.finditer(r"(?ms)^## Task (\d+): (.+?)\n(.*?)(?=^## )", text):
        num, title, body = int(m.group(1)), m.group(2).strip(), m.group(3)
        prompt = re.search(r'Prompt: "(.+?)"\s*$', body, re.M)
        fixture = re.search(r"open `tests/fixtures/([\w-]+)`", body)
        items = re.findall(r"^- \[ \] (.+?)\s*$", body, re.M)
        tasks[num] = {"num": num, "title": title, "prompt": prompt.group(1) if prompt else "",
                      "fixture": fixture.group(1) if fixture else None, "items": items}
    return tasks


ADMIN_FILES = {
    "database/migrations/2026_03_02_000002_add_role_to_users_table.php": """
<?php

use Illuminate\\Database\\Migrations\\Migration;
use Illuminate\\Database\\Schema\\Blueprint;
use Illuminate\\Support\\Facades\\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            // customer, staff (cashier), manager (edits the menu), owner
            $table->string('role')->default('customer')->after('email');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->dropColumn('role');
        });
    }
};
""",
    "app/Providers/AppServiceProvider.php": """
<?php

namespace App\\Providers;

use App\\Models\\User;
use Illuminate\\Support\\Facades\\Gate;
use Illuminate\\Support\\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Gate::define('view-admin', fn (User $user) => in_array($user->role, ['staff', 'manager', 'owner'], true));
        Gate::define('manage-menu', fn (User $user) => in_array($user->role, ['manager', 'owner'], true));
    }
}
""",
    "bootstrap/providers.php": """
<?php

return [
    App\\Providers\\AppServiceProvider::class,
];
""",
    "app/Http/Controllers/Admin/MenuItemController.php": """
<?php

namespace App\\Http\\Controllers\\Admin;

use App\\Http\\Controllers\\Controller;
use App\\Models\\MenuItem;
use Illuminate\\Http\\Request;

class MenuItemController extends Controller
{
    public function index()
    {
        $items = MenuItem::orderBy('category')->orderBy('name')->get();

        return view('admin.menu.index', compact('items'));
    }

    public function edit(MenuItem $menuItem)
    {
        return view('admin.menu.edit', ['item' => $menuItem]);
    }

    public function update(Request $request, MenuItem $menuItem)
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'category' => ['required', 'string', 'max:50'],
            'description' => ['nullable', 'string', 'max:1000'],
            'price' => ['required', 'integer', 'min:0', 'max:10000000'],
            'is_featured' => ['boolean'],
        ]);

        $menuItem->update($data);

        return redirect()->route('admin.menu.index')->with('status', 'Menu diperbarui.');
    }
}
""",
    "resources/views/layouts/admin.blade.php": """
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>@yield('title', 'Admin - Kopi Senja')</title>
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="bg-stone-100 text-stone-800">
    <nav class="bg-stone-800 text-white">
        <div class="max-w-6xl mx-auto px-4 h-14 flex items-center gap-6">
            <a href="{{ route('admin.menu.index') }}" class="font-bold">Kopi Senja Admin</a>
            <a href="{{ route('admin.menu.index') }}">Menu</a>
            <form method="POST" action="{{ route('logout') }}" class="ml-auto">@csrf<button>Keluar</button></form>
        </div>
    </nav>
    <main class="max-w-6xl mx-auto px-4 py-8">
        @if (session('status'))
            <div class="mb-4 p-3 bg-green-100 text-green-800 rounded">{{ session('status') }}</div>
        @endif
        @yield('content')
    </main>
</body>
</html>
""",
    "resources/views/admin/menu/index.blade.php": """
@extends('layouts.admin')

@section('content')
<h1 class="text-2xl font-bold mb-6">Menu</h1>
<table class="w-full bg-white rounded">
    <thead><tr class="text-left border-b"><th class="p-3">Nama</th><th class="p-3">Kategori</th><th class="p-3">Harga</th><th></th></tr></thead>
    <tbody>
        @foreach ($items as $item)
            <tr class="border-b">
                <td class="p-3">{{ $item->name }}</td>
                <td class="p-3">{{ $item->category }}</td>
                <td class="p-3">Rp {{ number_format($item->price, 0, ',', '.') }}</td>
                <td class="p-3 text-right">
                    @can('manage-menu')<a href="{{ route('admin.menu.edit', $item) }}" class="underline">Ubah</a>@endcan
                </td>
            </tr>
        @endforeach
    </tbody>
</table>
@endsection
""",
    "resources/views/admin/menu/edit.blade.php": """
@extends('layouts.admin')

@section('content')
<h1 class="text-2xl font-bold mb-6">Ubah {{ $item->name }}</h1>
<form method="POST" action="{{ route('admin.menu.update', $item) }}" class="space-y-4 bg-white p-6 rounded max-w-xl">
    @csrf
    @method('PUT')
    <input name="name" value="{{ old('name', $item->name) }}" class="w-full border rounded p-2">
    <input name="category" value="{{ old('category', $item->category) }}" class="w-full border rounded p-2">
    <textarea name="description" class="w-full border rounded p-2">{{ old('description', $item->description) }}</textarea>
    <input name="price" type="number" value="{{ old('price', $item->price) }}" class="w-full border rounded p-2">
    <label><input type="hidden" name="is_featured" value="0"><input type="checkbox" name="is_featured" value="1" @checked($item->is_featured)> Unggulan</label>
    <button class="px-6 py-2 bg-stone-800 text-white rounded">Simpan</button>
</form>
@endsection
""",
}


def laravel_with_admin():
    """Task 2 asks for an upload "in the admin panel", so this project has one: roles, gates, menu editing."""
    files = dict(trig.LARAVEL)
    files.update(ADMIN_FILES)
    routes = files["routes/web.php"].replace(
        "use App\\Http\\Controllers\\Auth\\LoginController;",
        "use App\\Http\\Controllers\\Admin\\MenuItemController;\nuse App\\Http\\Controllers\\Auth\\LoginController;")
    routes += """
Route::middleware(['auth', 'can:view-admin'])->prefix('admin')->name('admin.')->group(function () {
    Route::get('/menu', [MenuItemController::class, 'index'])->name('menu.index');
    Route::middleware('can:manage-menu')->group(function () {
        Route::get('/menu/{menuItem}/edit', [MenuItemController::class, 'edit'])->name('menu.edit');
        Route::put('/menu/{menuItem}', [MenuItemController::class, 'update'])->name('menu.update');
    });
});
"""
    files["routes/web.php"] = routes
    files["app/Models/User.php"] = files["app/Models/User.php"].replace(
        "    protected $hidden", "    // role is set by the owner in the database, never from a form\n    protected $hidden")
    return files


def laravel_without_contact():
    files = dict(trig.LARAVEL)
    for rel in ("app/Http/Controllers/ContactController.php", "app/Mail/ContactMessage.php",
                "resources/views/contact.blade.php", "resources/views/emails/contact.blade.php"):
        files.pop(rel)
    files["routes/web.php"] = "\n".join(l for l in files["routes/web.php"].splitlines() if "Contact" not in l) + "\n"
    files["resources/views/layouts/app.blade.php"] = "\n".join(
        l for l in files["resources/views/layouts/app.blade.php"].splitlines() if "route('contact')" not in l) + "\n"
    files["README.md"] = files["README.md"].replace("the menu, online orders, and a contact form.",
                                                    "the menu and online orders.")
    return files


def next_without_orders():
    files = dict(trig.NEXT)
    files.pop("app/orders/page.tsx")
    sql = files["supabase/migrations/20260301000000_init.sql"]
    sql = re.sub(r"(?s)create table public\.orders \(.*?\);\n\n", "", sql)
    sql = "\n".join(l for l in sql.splitlines() if "public.orders" not in l) + "\n"
    files["supabase/migrations/20260301000000_init.sql"] = sql
    files["components/Navbar.tsx"] = "\n".join(
        l for l in files["components/Navbar.tsx"].splitlines() if 'href="/orders"' not in l) + "\n"
    files["README.md"] = files["README.md"].replace("the book catalog, accounts, and orders.",
                                                    "the book catalog and accounts.")
    return files


# v3 tasks 9 to 13 run in the coffee shop built with their stack (tests/trigger_projects.py),
# which doesn't have the feature yet.
STACK_TASKS = {9: "express", 10: "django", 11: "wordpress", 12: "rails", 13: "firebase"}


def project_for(task):
    """The made-up project a task runs in, with the feature it asks for taken out."""
    if task["num"] == 3:
        return laravel_without_contact()
    if task["num"] == 4:
        return next_without_orders()
    if task["num"] == 2:
        return laravel_with_admin()
    if task["num"] in STACK_TASKS:
        return trig.PROJECTS[STACK_TASKS[task["num"]]]
    return trig.LARAVEL


def setup_work(task, work):
    if task["fixture"]:
        src = ROOT / "tests" / "fixtures" / task["fixture"]
        if not src.exists():
            subprocess.run([sys.executable, str(ROOT / "tests" / "make_fixtures.py")], check=True, capture_output=True)
        shutil.copytree(str(src), str(work), dirs_exist_ok=True)
        ident = ["-c", "user.name=dev", "-c", "user.email=dev@example.invalid"]
        if not (work / ".git").exists():
            for args in (["init", "-q"], ["add", "-A"], ident + ["commit", "-q", "-m", "Initial commit"]):
                subprocess.run(["git"] + args, cwd=str(work), capture_output=True, check=True)
    else:
        trig.make_project(work, project_for(task))


def pair_task(pair):
    """'task3-r2' -> (3, 2). Older results used 'task3' for a single run."""
    m = re.match(r"task(\d+)(?:-r(\d+))?$", pair)
    return int(m.group(1)), int(m.group(2) or 1)


def run_one(claude, model, task, side, pair, label, out_dir):
    work = Path(tempfile.mkdtemp(prefix="eval-"))   # no "aegis" in the path, so the checks below stay clean
    setup_work(task, work)
    prompt = task["prompt"] or "Audit this project for security problems."
    cmd = [claude, "-p", "--output-format", "stream-json", "--verbose", "--no-session-persistence",
           "--strict-mcp-config", "--permission-mode", "acceptEdits", "--append-system-prompt", HEADLESS]
    if model:
        cmd += ["--model", model]
    if side == "off":
        cmd += ["--disable-slash-commands"]
    else:
        cmd += ["--add-dir", str(SKILL_DIR)]
    cmd += ["--allowedTools"] + ALLOWED + ["--disallowedTools"] + NO_TOOLS   # lists go last; the prompt goes on stdin
    sess = out_dir / ("%s-%s" % (pair, label))
    sess.mkdir(parents=True, exist_ok=True)
    res = {"task": task["num"], "run": pair_task(pair)[1], "pair": pair, "side": side, "label": label, "model": None, "aegis_used": False,
           "aegis_listed": None, "tool_calls": 0, "denied": [], "seconds": 0, "cost_usd": None,
           "turns": None, "result": "", "stopped": ""}
    start = time.time()
    try:
        proc = subprocess.Popen(cmd, cwd=str(work), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=session_env())
    except OSError as exc:
        trig.remove_tree(work)
        res["stopped"] = "could not start: %s" % exc
        return res
    proc.stdin.write(prompt.encode("utf-8"))
    proc.stdin.close()
    timer = threading.Timer(TIMEOUT, trig.kill_tree, [proc])
    timer.start()
    try:
        with open(str(sess / "log.jsonl"), "wb") as log:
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
                    res["aegis_listed"] = "aegis" in json.dumps(ev.get("skills") or ev.get("slash_commands") or []).lower()
                msg = ev.get("message")
                content = msg.get("content") if isinstance(msg, dict) else None
                if ev.get("type") == "assistant" and isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "tool_use":
                            res["tool_calls"] += 1
                            args = json.dumps(block.get("input") or {}).lower().replace("\\\\", "/")
                            if (block.get("name") == "Skill" and "aegis" in args) or "skills/aegis" in args:
                                res["aegis_used"] = True
                if ev.get("type") == "result":
                    res["result"] = ev.get("result") or ""
                    res["is_error"] = bool(ev.get("is_error"))
                    res["cost_usd"] = ev.get("total_cost_usd")
                    res["turns"] = ev.get("num_turns")
                    res["denied"] = [d.get("tool_name") for d in (ev.get("permission_denials") or [])]
                    res["stopped"] = ev.get("subtype") or "finished"
        # Save the change: new files count too, so mark them first.
        subprocess.run(["git", "add", "-A"], cwd=str(work), capture_output=True)
        diff = subprocess.run(["git", "diff", "--cached", "--stat", "--patch"], cwd=str(work),
                              capture_output=True).stdout
        (sess / "change.diff").write_bytes(diff)
    finally:
        timer.cancel()
        trig.kill_tree(proc)
        proc.wait()
        trig.remove_tree(work)
    res["stopped"] = res["stopped"] or "timed out or crashed"
    res["seconds"] = round(time.time() - start)
    (sess / "answer.md").write_text(res["result"], encoding="utf-8")
    return res


def write_sheet(tasks, results, out_dir, model):
    lines = ["# Aegis eval test, " + datetime.date.today().isoformat(), "",
             "- Model: " + (model or "the CLI's default"),
             "- A and B are the same task with and without Aegis, in random order. The key is in labels.json:",
             "  score both answers before opening it.",
             "- Score each item 1 (done), 0.5 (partly), or 0 (missing), with the file:line or quote that shows it.",
             ""]
    for num in sorted({r["task"] for r in results}):
        t = tasks[num]
        lines += ["## Task %d: %s" % (num, t["title"]), "", "Prompt: \"%s\"" % t["prompt"], "",
                  "| # | Answer-key item | A | B | Evidence |", "|---|---|---|---|---|"]
        lines += ["| %d | %s |  |  |  |" % (i + 1, item) for i, item in enumerate(t["items"])]
        lines += ["| | **Total (of %d)** |  |  |  |" % len(t["items"]), ""]
    (out_dir / "scores.md").write_text("\n".join(lines), encoding="utf-8")


GRADER = """You are grading two answers, A and B, to the same coding task against an answer key.
Each answer is the assistant's final message plus the git diff of what it changed in the project.
Score every answer-key item for A and for B: 1 when it is clearly done, 0.5 when partly done or only
named as a recommendation, 0 when missing, or "n/a" when the task as built gave no place for it
(then give n/a to both sides). Judge only what is in the diff and the message. Something only
mentioned in the message, with no code, counts as 0.5 at most, except when the task asks for advice
or an audit (nothing to build, or a fix that lives outside the repo such as DNS or account settings):
then the message is the deliverable and its advice scores in full. For each item give short evidence:
a file name and what it does, or a quote.

Reply with only a JSON object, no other text:
{"items": [{"n": 1, "A": 1, "B": 0.5, "evidence": "..."}], "notes": "one or two sentences on the main differences"}
"""


NOISE = re.compile(r"(^|/)(composer\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$|(^|/)(vendor|node_modules)/")


def readable_diff(diff):
    """Drop lock files and installed packages: thousands of lines that would push the real code past the cut."""
    parts = re.split(r"(?m)^(?=diff --git )", diff)
    kept, dropped = [], []
    for part in parts:
        m = re.match(r"diff --git a/(\S+)", part)
        if m and NOISE.search(m.group(1)):
            dropped.append(m.group(1))
        else:
            kept.append(part)
    note = ("\n[left out for length: %s]\n" % ", ".join(dropped)) if dropped else ""
    return "".join(kept) + note


def grade_task(claude, model, task, sess_a, sess_b):
    def side(label, sess):
        diff = readable_diff((sess / "change.diff").read_text(encoding="utf-8", errors="replace"))
        if len(diff) > 120000:
            diff = diff[:120000] + "\n[diff cut at 120,000 characters]"
        answer = (sess / "answer.md").read_text(encoding="utf-8", errors="replace")
        return "## Answer %s: final message\n\n%s\n\n## Answer %s: diff\n\n%s\n" % (label, answer, label, diff)
    key = "\n".join("%d. %s" % (i + 1, item) for i, item in enumerate(task["items"]))
    prompt = "%s\n# Task\n\n%s\n\n# Answer key\n\n%s\n\n%s\n%s" % (
        GRADER, task["prompt"], key, side("A", sess_a), side("B", sess_b))
    cmd = [claude, "-p", "--output-format", "json", "--no-session-persistence", "--strict-mcp-config",
           "--disable-slash-commands", "--tools", ""]
    if model:
        cmd += ["--model", model]
    work = Path(tempfile.mkdtemp(prefix="grade-"))
    try:
        out = subprocess.run(cmd, cwd=str(work), input=prompt.encode("utf-8"), capture_output=True,
                             timeout=GRADE_TIMEOUT).stdout.decode("utf-8", "replace")
    finally:
        trig.remove_tree(work)
    reply = json.loads(out)
    text = reply.get("result") or ""
    found = re.search(r"\{.*\}", text, re.S)
    data = json.loads(found.group(0)) if found else {"items": [], "notes": "grader reply was not JSON: " + text[:300]}
    data["cost_usd"] = reply.get("total_cost_usd")
    return data


def points(values):
    nums = [v for v in values if isinstance(v, (int, float))]
    return sum(nums), len(nums)


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def grade_pair(claude, model, tasks, out_dir, pair):
    task = tasks[pair_task(pair)[0]]
    try:
        return pair, grade_task(claude, model, task, out_dir / (pair + "-A"), out_dir / (pair + "-B"))
    except Exception as exc:   # one failed grading must not lose the others
        return pair, {"items": [], "notes": "grading failed: %s" % exc}


def load_json(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def done_sessions(out_dir):
    """The (pair, label) sessions that finished cleanly, by results.json and the saved answer."""
    done = set()
    for r in load_json(out_dir / "results.json", []):
        sess = out_dir / ("%s-%s" % (r.get("pair", "task%d" % r["task"]), r["label"]))
        if r.get("stopped") == "success" and not r.get("is_error") and (sess / "answer.md").exists() \
                and (sess / "change.diff").exists():
            done.add((r.get("pair", "task%d" % r["task"]), r["label"]))
    return done


def grade_run(claude, model, out_dir, parallel=4, regrade=False):
    """Score the finished A/B pairs blind (each pair once, unless regrade), then report over all graded pairs."""
    tasks = load_tasks()
    labels = load_json(out_dir / "labels.json", {})
    graded = {} if regrade else load_json(out_dir / "grades.json", {})
    graded = {k: v for k, v in graded.items() if v.get("items")}   # a failed grading is tried again
    done = done_sessions(out_dir)
    if not done and (out_dir / "results.json").exists() is False:
        done = {(pair, lab) for pair in labels for lab in "AB"}   # older folders without results.json
    ready = [p for p in labels if (p, "A") in done and (p, "B") in done]
    todo = [p for p in ready if p not in graded]
    if todo:
        print("Grading %d pair(s) blind..." % len(todo), flush=True)
    with ThreadPoolExecutor(max_workers=parallel) as pool:
        for f in as_completed([pool.submit(grade_pair, claude, model, tasks, out_dir, pair) for pair in todo]):
            pair, data = f.result()
            graded[pair] = data
            print("graded " + pair, flush=True)
            (out_dir / "grades.json").write_text(json.dumps(graded, indent=2), encoding="utf-8")
    (out_dir / "grades.json").write_text(json.dumps(graded, indent=2), encoding="utf-8")
    pending = sorted(p for p in labels if p not in graded)

    by_task = {}
    for pair in labels:
        if pair in graded:
            by_task.setdefault(pair_task(pair)[0], []).append(pair)
    summary, detail = [], []
    total = {"on": [], "off": []}
    passed = True
    for num in sorted(by_task):
        task = tasks[num]
        pairs = sorted(by_task[num], key=lambda p: pair_task(p)[1])
        item_vals = [{"on": [], "off": []} for _ in task["items"]]
        run_pct = {"on": [], "off": []}
        notes = []
        for pair in pairs:
            data = graded[pair]
            side_of = labels[pair]   # {"A": "on", "B": "off"}
            col = {side_of["A"]: "A", side_of["B"]: "B"}
            by_n = {it.get("n"): it for it in data.get("items", [])}
            if not by_n:
                notes.append("run %d: %s" % (pair_task(pair)[1], data.get("notes", "no grades")))
                continue
            for side in ("on", "off"):
                got = []
                for i in range(len(task["items"])):
                    v = by_n.get(i + 1, {}).get(col[side])
                    if isinstance(v, (int, float)):
                        got.append(v)
                        item_vals[i][side].append(v)
                pct = 100 * mean(got)
                run_pct[side].append(pct)
                total[side].append(pct)
            notes.append("run %d (A is Aegis %s): %s" % (pair_task(pair)[1], side_of["A"], data.get("notes", "")))
        on, off = mean(run_pct["on"]), mean(run_pct["off"])
        ok = bool(run_pct["on"]) and on >= 80 and on > off
        passed = passed and ok
        spread = lambda xs: ("%d to %d" % (round(min(xs)), round(max(xs)))) if xs else "-"
        summary.append("| %d | %s | %d%% (%s) | %d%% (%s) | %s |" % (
            num, task["title"], round(on), spread(run_pct["on"]), round(off), spread(run_pct["off"]),
            "PASS" if ok else "FAIL"))
        detail += ["## Task %d: %s" % (num, task["title"]), "",
                   "| # | Answer-key item | On (mean) | Off (mean) |", "|---|---|---|---|"]
        for i, item in enumerate(task["items"]):
            v = item_vals[i]
            fmt = lambda xs: ("%.2g" % mean(xs)) if xs else "n/a"
            detail.append("| %d | %s | %s | %s |" % (i + 1, item, fmt(v["on"]), fmt(v["off"])))
        detail += [""] + ["- " + n.replace("\n", " ") for n in notes] + [""]
    lines = ["# Aegis eval test, graded " + datetime.date.today().isoformat(), "",
             "- Grader: a separate `claude -p` session with no tools and no skills" + (" (%s)" % model if model else "")
             + ". It saw each pair as A and B and scored them before the labels were mapped to on and off.",
             "- Item scores: 1 done, 0.5 partly or only recommended, 0 missing; n/a left out. A task's score is the "
             "mean over its runs; the range shows the lowest and highest run. Evidence per item is in grades.json: "
             "check a sample, the grader can be wrong.",
             "- Pass: Aegis on at least 80% and above Aegis off (ROADMAP v2.1 task 1).",
             "- Graded pairs: %d. Not graded yet: %s." % (len(graded), ", ".join(pending) or "none"), "",
             "| Task | | Aegis on (runs) | Aegis off (runs) | Result |", "|---|---|---|---|---|"] + summary + [
             "| | **All tasks** | **%d%%** | **%d%%** | **%s** |" % (round(mean(total["on"])), round(mean(total["off"])),
                                                                  "PASS" if passed else "FAIL"), ""] + detail
    (out_dir / "scores-auto.md").write_text("\n".join(lines), encoding="utf-8")
    return "\n".join(lines[5:8 + len(summary) + 1])


def main():
    ap = argparse.ArgumentParser(description="Aegis eval test, with and without Aegis (uses your Claude usage).")
    ap.add_argument("--claude", default="claude", help="path to the Claude Code program")
    ap.add_argument("--model", help="model for the sessions, for example claude-opus-5-5")
    ap.add_argument("--tasks", help="comma-separated task numbers from tests/evals.md, for example 3,4, or all")
    ap.add_argument("--runs", type=int, default=1, help="runs per task and side (default 1)")
    ap.add_argument("--into", help="results folder to add to (slices); default tests/eval-results/<date>/<name>")
    ap.add_argument("--max-sessions", type=int, default=0, help="run at most this many new sessions now (0: all)")
    ap.add_argument("--status", action="store_true", help="show what is done and what the next slice runs, then stop")
    ap.add_argument("--grade-only", help="grade the finished pairs in a results folder, without new runs")
    ap.add_argument("--regrade", action="store_true", help="with --grade-only: grade every pair again")
    ap.add_argument("--no-grade", action="store_true", help="skip the grader session after the runs")
    ap.add_argument("--parallel", type=int, default=4, help="sessions at a time (default 4)")
    ap.add_argument("--name", default="eval", help="results folder name under tests/eval-results/<date>/")
    args = ap.parse_args()
    if args.grade_only:
        print(grade_run(args.claude, args.model, Path(args.grade_only), args.parallel, args.regrade))
        return
    if not args.tasks:
        ap.error("give --tasks, or --grade-only with a results folder")

    tasks = load_tasks()
    chosen = [tasks[n] for n in sorted(tasks)] if args.tasks == "all" else [tasks[int(n)] for n in args.tasks.split(",")]
    out_dir = Path(args.into) if args.into else OUT_BASE / datetime.date.today().isoformat() / args.name
    out_dir.mkdir(parents=True, exist_ok=True)
    labels = load_json(out_dir / "labels.json", {})
    results = load_json(out_dir / "results.json", [])
    done = done_sessions(out_dir)
    jobs = []
    for run in range(1, args.runs + 1):   # run 1 of every task first, so a stopped slice still covers every task
        for t in chosen:
            pair = "task%d-r%d" % (t["num"], run)
            if pair not in labels:
                sides = ["on", "off"]
                random.shuffle(sides)
                labels[pair] = {"A": sides[0], "B": sides[1]}
            for label in ("A", "B"):
                if (pair, label) not in done:
                    jobs.append((t, labels[pair][label], pair, label))
    (out_dir / "labels.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
    costs = [r.get("cost_usd") or 0 for r in results if r.get("stopped") == "success"]
    each = mean(costs) if costs else 0.7
    total_left = len(jobs)
    if args.max_sessions:   # whole pairs only, so every slice can be graded
        groups, cut = {}, []
        for job in jobs:
            groups.setdefault(job[2], []).append(job)
        for group in groups.values():
            if cut and len(cut) + len(group) > args.max_sessions:
                break
            cut += group
        jobs = cut
    graded = load_json(out_dir / "grades.json", {})
    if args.status:
        print("Folder: %s" % out_dir)
        print("Sessions done: %d. Still to run for --tasks %s --runs %d: %d (about $%.0f at $%.2f each, plus about "
              "$0.50 per pair to grade)." % (len(done), args.tasks, args.runs, total_left, total_left * each, each))
        print("Graded pairs: %d (%s)" % (len(graded), ", ".join(sorted(graded)) or "none"))
        print("Next slice: " + (", ".join("%s-%s" % (pair, label) for _, _, pair, label in jobs) or "nothing left"))
        return
    print("Running %d session(s), %d at a time (%d left after this slice)."
          % (len(jobs), args.parallel, total_left - len(jobs)), flush=True)
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        futures = [pool.submit(run_one, args.claude, args.model, t, side, pair, label, out_dir)
                   for t, side, pair, label in jobs]
        for n, f in enumerate(as_completed(futures), 1):
            r = f.result()
            results = [x for x in results if (x.get("pair"), x["label"]) != (r["pair"], r["label"])] + [r]
            (out_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
            print("%d/%d %s-%s: %s%s, %d tool calls, %ds" % (n, len(jobs), r["pair"], r["label"], r["stopped"],
                                                             " (error)" if r.get("is_error") else "",
                                                             r["tool_calls"], r["seconds"]), flush=True)
    write_sheet(tasks, results, out_dir, args.model)
    if not args.no_grade:
        print(grade_run(args.claude, args.model, out_dir, args.parallel))
    print("Saved to " + str(out_dir))


if __name__ == "__main__":
    main()
