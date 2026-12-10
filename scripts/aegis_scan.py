#!/usr/bin/env python3
"""
Aegis scan: a static security check for website projects.

Reads a project folder and reports common security mistakes in Laravel,
Next.js, React, Supabase, Node, and Docker setups, each with file:line and a
fix. It only reads files and sends nothing anywhere. With --audit it also runs
`composer audit` and `npm audit` when those tools are installed.

Python 3.8+, standard library only.

Usage:
  python aegis_scan.py [--path .] [--format md|json] [--out FILE] [--audit]
                       [--fail-on high|medium|low|none] [--max-per-rule 15]

Exit code: 1 if any finding is at or above --fail-on (default: high), else 0.
Findings are leads to confirm in the code, not verdicts.
"""

import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}

SKIP_DIR_NAMES = {
    ".git", "node_modules", "vendor", ".next", ".nuxt", ".svelte-kit", ".output",
    "dist", "build", "out", "coverage", ".turbo", ".vercel", ".netlify", ".idea",
    ".vscode", "__pycache__", ".venv", "venv", ".cache", ".parcel-cache",
    ".pnpm-store", ".yarn", "bower_components", "aegis-workspace",
}
LARAVEL_SKIP_PREFIXES = (
    "storage/", "bootstrap/cache/", "public/build/", "public/vendor/",
)
SCAN_SUFFIXES = (
    ".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".astro", ".html", ".htm", ".twig", ".sql", ".yml", ".yaml", ".json", ".conf",
    ".ini", ".toml", ".py", ".rb", ".go", ".sh", ".xml",
)
SCAN_NAMES = {"dockerfile", ".htaccess", "caddyfile"}
LOCK_NAMES = {"package-lock.json", "composer.lock", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
MAX_BYTES = 1_500_000
JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
PHP_SUFFIXES = (".php",)
BLADE_SUFFIXES = (".blade.php",)
DB_PORTS = {"3306", "5432", "6379", "27017", "9200", "1433", "5984", "11211"}


# ---------------------------------------------------------------- report ---

class Report:
    def __init__(self, max_per_rule):
        self.findings = []
        self.per_rule = {}
        self.suppressed = {}
        self.max_per_rule = max_per_rule
        self.files_scanned = 0
        self.stack = []
        self.notes = []

    def add(self, sev, rule, title, file=None, line=None, snippet=None, fix=None):
        self.per_rule[rule] = self.per_rule.get(rule, 0) + 1
        if self.per_rule[rule] > self.max_per_rule:
            self.suppressed[rule] = self.suppressed.get(rule, 0) + 1
            return
        self.findings.append({
            "severity": sev, "rule": rule, "title": title, "file": file,
            "line": line, "snippet": snippet, "fix": fix,
        })


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def snippet(lines, n):
    if not n or n < 1 or n > len(lines):
        return None
    s = lines[n - 1].strip()
    return s if len(s) <= 160 else s[:157] + "..."


def is_comment(line):
    s = line.strip()
    return s.startswith(("//", "#", "*", "/*", "<!--", "{{--", "-- "))


# ----------------------------------------------------------------- rules ---

class Rule:
    def __init__(self, rid, sev, title, pattern, fix, suffixes=None, path=None,
                 exclude=None, require=None, flags=0, skip_comments=True):
        self.rid, self.sev, self.title, self.fix = rid, sev, title, fix
        self.rx = re.compile(pattern, flags)
        self.suffixes = suffixes
        self.path = re.compile(path) if path else None
        self.exclude = re.compile(exclude, flags) if exclude else None
        self.require = re.compile(require, flags) if require else None
        self.skip_comments = skip_comments

    def applies(self, rel):
        low = rel.lower()
        if self.suffixes and not low.endswith(self.suffixes):
            return False
        if self.path and not self.path.search(rel):
            return False
        return True


SQL_RAW = (r"(?:DB::(?:raw|statement|select|selectOne|insert|update|delete|unprepared)"
           r"|(?:->|::)(?:whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|selectRaw|groupByRaw|fromRaw))")

RULES = [
    # PHP and Laravel
    Rule("php.raw-blade", "medium", "Unescaped Blade output {!! !!}", r"\{!!(.*?)!!\}",
         "Use {{ }} for text. If HTML is truly needed, clean it first with HTML Purifier (mews/purifier).",
         suffixes=BLADE_SUFFIXES,
         exclude=r"\{!!\s*(?:csrf_field|method_field|__\(|trans\(|trans_choice\(|\$slot\b|\$attributes\b|config\(|asset\(|url\(|route\(|json_encode\(|Js::from|nl2br\(\s*e\()"),
    Rule("php.sql-interp", "high", "SQL built from a string with a variable",
         SQL_RAW + r'\s*\(\s*"[^"]*\$[A-Za-z_{]',
         "Use bindings: DB::select('... where id = ?', [$id]) or whereRaw('total > ?', [$min]). Map column names through an allowlist.",
         suffixes=PHP_SUFFIXES),
    Rule("php.sql-concat", "high", "SQL built from a string with a variable",
         SQL_RAW + r"""\s*\(\s*(?:"[^"]*"|'[^']*')\s*\.\s*\$""",
         "Use bindings: DB::select('... where id = ?', [$id]) or whereRaw('total > ?', [$min]). Map column names through an allowlist.",
         suffixes=PHP_SUFFIXES),
    Rule("php.mass-assign", "high", "Mass assignment from the whole request",
         r"\$request->all\(\)|request\(\)->all\(\)|\$request->input\(\)\s*[,)]|Request::all\(\)|Input::all\(\)",
         "Use $request->validated() from a Form Request, or $request->only([...]), and keep $fillable tight.",
         suffixes=PHP_SUFFIXES,
         require=r"(?:create|update|fill|forceFill|insert|updateOrCreate|firstOrCreate|firstOrNew|make)\s*\("),
    Rule("php.guarded-empty", "medium", "Model allows mass assignment of every column",
         r"\$guarded\s*=\s*\[\s*\]", "Declare $fillable with only the fields users may set.",
         suffixes=PHP_SUFFIXES),
    Rule("php.unserialize", "medium", "unserialize() can run code when input is user-controlled",
         r"(?<![\w>:$])unserialize\s*\(", "Use json_decode() for anything from a request, cookie, cache, or upload.",
         suffixes=PHP_SUFFIXES),
    Rule("php.eval", "high", "eval() runs a string as code", r"(?<![\w>:$])eval\s*\(",
         "Remove eval(); restructure the code so no string is ever executed.", suffixes=PHP_SUFFIXES),
    Rule("php.shell", "medium", "Shell command run from PHP",
         r"(?<![\w>:$])(?:shell_exec|exec|system|passthru|proc_open|popen)\s*\(",
         "Prefer Process::run([...]) with an argument array; never put user input into a shell string.",
         suffixes=PHP_SUFFIXES),
    Rule("php.weak-hash", "high", "Password hashed with MD5 or SHA-1",
         r"(?:md5|sha1)\s*\(\s*\$[\w\->\[\]'\"]*pass", "Use Hash::make() or password_hash() (bcrypt or Argon2id).",
         suffixes=PHP_SUFFIXES, flags=re.I),
    Rule("php.tls-off", "high", "TLS certificate verification turned off",
         r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:=>|,)\s*(?:false|0)\b|['\"]verify['\"]\s*=>\s*false|->withoutVerifying\(\)",
         "Remove it and fix the certificate or CA bundle instead; without verification anyone on the network can intercept the call.",
         suffixes=PHP_SUFFIXES),
    Rule("php.without-middleware", "low", "Route skips middleware", r"->withoutMiddleware\(",
         "Confirm each skipped middleware is safe to skip; never auth or CSRF without another check.",
         suffixes=PHP_SUFFIXES),
    Rule("php.csrf-except", "low", "CSRF exceptions configured",
         r"validateCsrfTokens\(\s*except|protected\s+\$except\s*=",
         "Only routes that verify requests another way (signed webhooks) should be exempt.",
         suffixes=PHP_SUFFIXES),
    Rule("php.public-disk", "low", "File stored on the public disk",
         r"Storage::disk\(\s*['\"]public['\"]\s*\)|->storePublicly(?:As)?\(",
         "Keep receipts, IDs, and personal files on the private local disk and serve them through an authorizing controller.",
         suffixes=PHP_SUFFIXES),
    Rule("php.weak-random", "medium", "Predictable random value used for a secret",
         r"(?:\b(?:rand|mt_rand|uniqid|str_shuffle|lcg_value)\s*\(.*(?:token|otp|pin|code|password|secret|reset))"
         r"|(?:(?:token|otp|pin|code|password|secret|reset).*\b(?:rand|mt_rand|uniqid|str_shuffle|lcg_value)\s*\()",
         "Use random_int(), random_bytes(), or Str::random() for tokens, OTPs, and PINs.",
         suffixes=PHP_SUFFIXES, flags=re.I),
    Rule("php.debug-config", "high", "Debug mode hard-coded on", r"['\"]debug['\"]\s*=>\s*true",
         "Use 'debug' => (bool) env('APP_DEBUG', false).", suffixes=PHP_SUFFIXES, path=r"(^|/)config/app\.php$"),
    Rule("php.session-insecure", "medium", "Session cookie Secure flag hard-coded off",
         r"['\"]secure['\"]\s*=>\s*false", "Use 'secure' => env('SESSION_SECURE_COOKIE') and set it to true in production.",
         suffixes=PHP_SUFFIXES, path=r"(^|/)config/session\.php$"),
    Rule("html.alpine-x-html", "medium", "Alpine x-html renders raw HTML", r"\bx-html\s*=",
         "Use x-text, or sanitize with DOMPurify before using x-html.",
         suffixes=(".php", ".html", ".htm", ".js", ".ts", ".vue")),
    # JavaScript and TypeScript
    Rule("js.dangerous-html", "medium", "React raw HTML (dangerouslySetInnerHTML)", r"dangerouslySetInnerHTML",
         "Pass the HTML through DOMPurify.sanitize() first, or render it as text.", suffixes=JS_SUFFIXES),
    Rule("js.inner-html", "medium", "Raw HTML written into the page",
         r"\.(?:innerHTML|outerHTML)\s*=(?!=)|\.insertAdjacentHTML\s*\(|document\.write\s*\(",
         "Use textContent, or sanitize with DOMPurify first.", suffixes=JS_SUFFIXES),
    Rule("js.v-html", "medium", "Vue v-html renders raw HTML", r"\bv-html\s*=",
         "Render as text, or sanitize with DOMPurify first.", suffixes=(".vue", ".html", ".js", ".ts")),
    Rule("js.eval", "high", "Code built from a string (eval or new Function)",
         r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(",
         "Remove it; parse data with JSON.parse and keep code out of strings.", suffixes=JS_SUFFIXES),
    Rule("js.tls-off", "high", "TLS certificate verification turned off",
         r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
         "Remove it and fix the certificate chain instead.", suffixes=JS_SUFFIXES + (".env",)),
    Rule("js.token-localstorage", "medium", "Auth token stored in localStorage",
         r"localStorage\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|session|auth)",
         "Keep session tokens in HttpOnly cookies (for Supabase, use @supabase/ssr). Any XSS can read localStorage.",
         suffixes=JS_SUFFIXES, flags=re.I),
    Rule("js.weak-random", "medium", "Math.random() used for a secret",
         r"Math\.random\(\).*(?:token|otp|pin|secret|password|code)|(?:token|otp|pin|secret|password|code).*Math\.random\(\)",
         "Use crypto.randomUUID() or crypto.getRandomValues().", suffixes=JS_SUFFIXES, flags=re.I),
    Rule("js.jwt-decode", "low", "jwt.decode() does not verify the signature", r"\bjwt\.decode\s*\(",
         "Use jwt.verify() with the expected algorithm pinned.", suffixes=JS_SUFFIXES),
    Rule("js.alg-none", "high", "JWT algorithm 'none' allowed", r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]",
         "Allow only the algorithm you sign with, for example ['HS256'] or ['RS256'].", suffixes=JS_SUFFIXES, flags=re.I),
    Rule("next.images-wildcard", "medium", "Next.js image optimizer accepts any host", r"hostname\s*:\s*['\"]\*\*['\"]",
         "List exact hosts in images.remotePatterns.", path=r"(^|/)next\.config\.[cm]?[jt]s$"),
    # Any file, including env files
    Rule("env.public-secret", "high", "Secret exposed through a public env variable",
         r"\b(?:NEXT_PUBLIC|VITE|PUBLIC|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|SERVER_KEY)[A-Z0-9_]*",
         "Variables with these prefixes are bundled into the browser. Rename without the prefix and use them only in server code.",
         skip_comments=False),
]


# --------------------------------------------------------------- secrets ---

SECRET_PATTERNS = [
    ("secret.aws-key", "high", "AWS access key in a file", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("secret.private-key", "high", "Private key in a file",
     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY"),
    ("secret.github-token", "high", "GitHub token in a file",
     r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ("secret.slack-token", "high", "Slack token in a file", r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    ("secret.stripe-live", "high", "Stripe live secret key in a file", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("secret.midtrans-server", "high", "Midtrans production server key in a file", r"(?<![\w-])Mid-server-[A-Za-z0-9_-]{16,}"),
    ("secret.midtrans-sandbox", "medium", "Midtrans sandbox server key in a file", r"\bSB-Mid-server-[A-Za-z0-9_-]{16,}"),
    ("secret.xendit", "high", "Xendit secret key in a file", r"\bxnd_(?:production|development)_[A-Za-z0-9]{20,}"),
    ("secret.supabase-secret", "high", "Supabase secret key in a file", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    ("secret.ai-key", "high", "AI provider API key in a file", r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}"),
    ("secret.google-key", "medium", "Google API key in a file (it must be restricted)", r"\bAIza[0-9A-Za-z_-]{35}\b"),
]
SECRET_RX = [(r, s, t, re.compile(p)) for r, s, t, p in SECRET_PATTERNS]
JWT_RX = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")
SECRET_FIX = ("Move it to an environment variable on the server, rotate the key (it is compromised once committed), "
              "and scan git history with gitleaks.")


def jwt_role(payload_b64):
    try:
        pad = "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", "replace"))
        return data.get("role") if isinstance(data, dict) else None
    except Exception:
        return None


def scan_secrets(rel, text, lines, rep, example_env=False):
    for rid, sev, title, rx in SECRET_RX:
        for m in rx.finditer(text):
            n = line_of(text, m.start())
            if example_env:
                rep.add("medium", rid, "Real-looking secret in an example env file", rel, n, snippet(lines, n),
                        "Example files should hold fake placeholder values; rotate the key if it is real.")
            else:
                rep.add(sev, rid, title, rel, n, snippet(lines, n), SECRET_FIX)
    for m in JWT_RX.finditer(text):
        role = jwt_role(m.group(1))
        n = line_of(text, m.start())
        if role == "service_role":
            rep.add("high", "secret.supabase-service-role", "Supabase service_role key in a file", rel, n,
                    snippet(lines, n), "The service_role key bypasses RLS. Keep it only in server environment variables and rotate it.")
        elif role in ("anon", "authenticated"):
            continue
        elif not example_env:
            rep.add("low", "secret.jwt", "Hard-coded JWT", rel, n, snippet(lines, n),
                    "Don't commit tokens; load them from the environment.")


# ------------------------------------------------------------------- env ---

def parse_env(text):
    out = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        if s.startswith("export "):
            s = s[7:]
        k, v = s.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def env_line(text, key):
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.strip().startswith(key + "="):
            return i
    return None


def is_env_name(name):
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def is_example_env(name):
    low = name.lower()
    return any(w in low for w in ("example", "sample", "dist", "template", "defaults"))


def check_env_file(rel, text, rep, is_laravel):
    env = parse_env(text)
    name = Path(rel).name.lower()
    prod_file = any(w in name for w in ("prod", "production"))
    app_env = env.get("APP_ENV", "").lower()
    is_prod = prod_file or app_env in ("production", "prod")
    if env.get("APP_DEBUG", "").lower() in ("true", "1"):
        n = env_line(text, "APP_DEBUG")
        if is_prod:
            rep.add("high", "env.debug-prod", "APP_DEBUG=true in a production env file", rel, n, "APP_DEBUG=true",
                    "Set APP_DEBUG=false in production. Debug pages leak environment variables, code, and queries.")
        else:
            rep.add("info", "env.debug-local", "APP_DEBUG=true (fine only on your own machine)", rel, n, "APP_DEBUG=true",
                    "Make sure the production .env sets APP_DEBUG=false.")
    if is_laravel and "APP_KEY" in env and not env["APP_KEY"]:
        rep.add("medium", "env.app-key-empty", "APP_KEY is empty", rel, env_line(text, "APP_KEY"), "APP_KEY=",
                "Run php artisan key:generate, and back the key up: losing it makes encrypted data unreadable.")
    if is_laravel and is_prod and env.get("SESSION_SECURE_COOKIE", "").lower() not in ("true", "1"):
        rep.add("medium", "env.session-secure", "SESSION_SECURE_COOKIE not true in production", rel,
                env_line(text, "SESSION_SECURE_COOKIE"), None, "Set SESSION_SECURE_COOKIE=true so cookies only travel over HTTPS.")
    if is_prod and env.get("APP_URL", "").startswith("http://") and "localhost" not in env.get("APP_URL", ""):
        rep.add("medium", "env.app-url-http", "APP_URL uses http:// in production", rel, env_line(text, "APP_URL"),
                "APP_URL=" + env["APP_URL"], "Use https:// so generated links and redirects stay on HTTPS.")
    public_prefixes = ("NEXT_PUBLIC_", "VITE_", "PUBLIC_", "EXPO_PUBLIC_", "REACT_APP_")
    for key, value in env.items():
        if not key.startswith(public_prefixes):
            continue
        m = JWT_RX.search(value)
        if (m and jwt_role(m.group(1)) == "service_role") or "sb_secret_" in value:
            rep.add("high", "env.public-service-key", "Service key placed in a public env variable: " + key, rel,
                    env_line(text, key), key + "=...",
                    "This value ships to every browser and bypasses RLS. Move it to a server-only variable and rotate it.")


# ------------------------------------------------------------- utilities ---

def git_tracked(root):
    if not shutil.which("git"):
        return None
    try:
        p = subprocess.run(["git", "ls-files", "-z"], cwd=str(root), capture_output=True, timeout=30)
        if p.returncode != 0:
            return None
        return {x for x in p.stdout.decode("utf-8", "replace").split("\0") if x}
    except Exception:
        return None


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def walk(root, is_laravel):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                continue
            if p.is_dir():
                if p.name in SKIP_DIR_NAMES:
                    continue
                if is_laravel and (rel + "/").startswith(LARAVEL_SKIP_PREFIXES):
                    continue
                stack.append(p)
            elif p.is_file():
                yield p, rel


def wanted(p):
    name = p.name.lower()
    if name in LOCK_NAMES or name.endswith((".min.js", ".min.css", ".map")):
        return False
    if is_env_name(name) or name in SCAN_NAMES or name.startswith(("docker-compose", "compose.")):
        return True
    return name.endswith(SCAN_SUFFIXES)


def read_text(p):
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:2048]:
        return None
    return data.decode("utf-8", "replace")


# ------------------------------------------------------- project checks ---

def detect_stack(root, rep):
    info = {"laravel": False, "next": False, "supabase": False, "fortify": False, "composer": None, "package": None}
    composer = read_json(root / "composer.json") if (root / "composer.json").exists() else None
    package = read_json(root / "package.json") if (root / "package.json").exists() else None
    info["composer"], info["package"] = composer, package
    if composer:
        req = {**(composer.get("require") or {}), **(composer.get("require-dev") or {})}
        info["laravel"] = "laravel/framework" in req or (root / "artisan").exists()
        info["fortify"] = "laravel/fortify" in req
        version = req.get("laravel/framework")
        lock = read_json(root / "composer.lock") if (root / "composer.lock").exists() else None
        if lock:
            for pkg in lock.get("packages", []):
                if pkg.get("name") == "laravel/framework":
                    version = pkg.get("version")
        if info["laravel"]:
            rep.stack.append("Laravel " + (version or "?"))
    elif (root / "artisan").exists():
        info["laravel"] = True
        rep.stack.append("Laravel")
    if package:
        deps = {**(package.get("dependencies") or {}), **(package.get("devDependencies") or {})}
        lock = read_json(root / "package-lock.json") if (root / "package-lock.json").exists() else None

        def ver(name):
            if lock and isinstance(lock.get("packages"), dict):
                v = lock["packages"].get("node_modules/" + name, {}).get("version")
                if v:
                    return v
            return deps.get(name, "?")

        if "next" in deps:
            info["next"] = True
            rep.stack.append("Next.js " + ver("next"))
        if "react" in deps:
            rep.stack.append("React " + ver("react"))
        if "@supabase/supabase-js" in deps or "@supabase/ssr" in deps:
            info["supabase"] = True
            rep.stack.append("Supabase JS " + ver("@supabase/supabase-js"))
        if not info["next"] and not deps.get("react") and deps:
            rep.stack.append("Node project")
    if (root / "supabase").is_dir():
        info["supabase"] = True
        if not any(s.startswith("Supabase") for s in rep.stack):
            rep.stack.append("Supabase")
    return info


def check_dependencies(root, info, rep):
    if (root / "composer.json").exists() and not (root / "composer.lock").exists():
        rep.add("medium", "deps.no-lock", "composer.json without composer.lock", "composer.json", None, None,
                "Commit composer.lock so every install gets the exact audited versions.")
    if (root / "package.json").exists() and not any(
            (root / n).exists() for n in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")):
        rep.add("medium", "deps.no-lock", "package.json without a lock file", "package.json", None, None,
                "Commit the lock file and install with npm ci (or pnpm install --frozen-lockfile).")
    composer = info.get("composer") or {}
    req = composer.get("require") or {}
    if "barryvdh/laravel-debugbar" in req:
        rep.add("high", "laravel.debugbar-prod", "Debugbar is a production dependency", "composer.json", None, None,
                "Move it to require-dev (composer require --dev barryvdh/laravel-debugbar). It exposes queries and request data.")
    if "laravel/telescope" in req:
        rep.add("medium", "laravel.telescope-prod", "Telescope is a production dependency", "composer.json", None, None,
                "Move it to require-dev, or gate /telescope with the viewTelescope gate in production.")


def public_files(folder):
    import os
    for dirpath, dirnames, filenames in os.walk(folder, followlinks=False):
        dirnames[:] = [n for n in dirnames if n not in SKIP_DIR_NAMES]
        for n in filenames:
            p = Path(dirpath) / n
            if p.is_file() and not p.is_symlink():
                yield p


def check_public_files(root, tracked, rep):
    for web in ("public", "public_html", "www", "htdocs"):
        d = root / web
        if not d.is_dir():
            continue
        if (d / ".git").exists():
            rep.add("high", "public.git", "A .git folder inside the web root", web + "/.git", None, None,
                    "Move the repository out of the web root; /.git exposes your whole source code.")
        for p in public_files(d):
            rel = p.relative_to(root).as_posix()
            if "/build/" in rel or "/vendor/" in rel:
                continue
            name = p.name.lower()
            if is_env_name(name) or name.endswith((".sql", ".bak", ".old", ".orig", ".swp", ".log", ".sqlite", ".db")):
                rep.add("high", "public.exposed-file", "Sensitive file inside the web root", rel, None, None,
                        "Move it out of the public folder; anyone can download it by URL.")
            elif name.endswith((".zip", ".tar", ".gz", ".tgz", ".7z", ".rar")):
                rep.add("medium", "public.archive", "Archive inside the web root", rel, None, None,
                        "Make sure it isn't a backup or source export; move backups out of the public folder.")
            elif name.endswith(".php") and name != "index.php":
                text = read_text(p) or ""
                if "phpinfo(" in text:
                    rep.add("high", "public.phpinfo", "phpinfo() page inside the web root", rel, None, None,
                            "Delete it; it reveals server paths, versions, and environment variables.")


def check_git_env(root, tracked, rep):
    env_files = [p for p in root.iterdir() if p.is_file() and is_env_name(p.name.lower())]
    real = [p for p in env_files if not is_example_env(p.name)]
    if tracked is not None:
        for p in real:
            if p.name in tracked:
                rep.add("high", "env.committed", "Real env file is committed to git", p.name, None, None,
                        "git rm --cached " + p.name + ", add it to .gitignore, and rotate every secret it contained.")
    if real:
        gi = root / ".gitignore"
        lines = []
        if gi.exists():
            lines = [ln.strip() for ln in (read_text(gi) or "").splitlines()]
        patterns = {".env", "/.env", ".env*", "*.env", ".env.*", "/.env*", ".env.local", "*.local"}
        if not any(ln in patterns for ln in lines):
            rep.add("medium", "env.not-ignored", ".env is not listed in .gitignore", ".gitignore", None, None,
                    "Add .env (and .env.*, keeping .env.example) to .gitignore.")


def check_sql(sql_files, info, rep):
    if not info.get("supabase") or not sql_files:
        return
    tables, rls = {}, set()
    create_rx = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?", re.I)
    rls_rx = re.compile(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", re.I)
    stmt_start = re.compile(r"create\s+(?:or\s+replace\s+)?(?:function|table|policy|view|trigger|index|type|schema|extension)\b", re.I)
    for rel, text in sql_files:
        lines = text.splitlines()
        for m in create_rx.finditer(text):
            schema = (m.group(1) or "public").lower()
            if schema == "public":
                tables.setdefault(m.group(2).lower(), (rel, line_of(text, m.start())))
        for m in rls_rx.finditer(text):
            if (m.group(1) or "public").lower() == "public":
                rls.add(m.group(2).lower())
        starts = [m.start() for m in stmt_start.finditer(text)] + [len(text)]
        for i in range(len(starts) - 1):
            chunk = text[starts[i]:starts[i + 1]]
            head = chunk[:80].lower()
            n = line_of(text, starts[i])
            if re.match(r"create\s+(?:or\s+replace\s+)?function", head):
                if re.search(r"security\s+definer", chunk, re.I):
                    if not re.search(r"set\s+search_path", chunk, re.I):
                        rep.add("high", "sql.definer-search-path", "SECURITY DEFINER function without a fixed search_path",
                                rel, n, snippet(lines, n),
                                "Add SET search_path = '' and schema-qualify names; definer functions bypass RLS.")
                    else:
                        rep.add("low", "sql.definer", "SECURITY DEFINER function (bypasses RLS)", rel, n, snippet(lines, n),
                                "Check permissions inside it, and revoke execute from anon and public if they shouldn't call it.")
            elif re.match(r"create\s+(?:or\s+replace\s+)?view", head):
                stmt = chunk.split(";", 1)[0]
                if not re.search(r"security_invoker", stmt, re.I):
                    rep.add("medium", "sql.view-definer", "View runs with its owner's rights (bypasses RLS)", rel, n,
                            snippet(lines, n), "Create it with (security_invoker = true).")
            elif re.match(r"create\s+policy", head):
                stmt = chunk.split(";", 1)[0]
                if re.search(r"user_metadata", stmt, re.I):
                    rep.add("high", "sql.policy-user-metadata", "Policy trusts user_metadata, which users can edit",
                            rel, n, snippet(lines, n), "Use app_metadata or your own roles table.")
                if re.search(r"(?:using|with\s+check)\s*\(\s*true\s*\)", stmt, re.I):
                    cmd = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", stmt, re.I)
                    cmd = cmd.group(1).lower() if cmd else "all"
                    if cmd == "select":
                        rep.add("low", "sql.policy-true-read", "Policy makes every row readable", rel, n, snippet(lines, n),
                                "Fine for public catalogs (products, prices). Otherwise scope it, for example to (select auth.uid()) = user_id.")
                    elif cmd == "insert":
                        rep.add("medium", "sql.policy-true-insert", "Policy lets anyone insert rows", rel, n, snippet(lines, n),
                                "Add a with check that ties new rows to the user, and rate limit the endpoint that writes them.")
                    else:
                        rep.add("high", "sql.policy-true-write", "Policy lets anyone change or delete every row", rel, n,
                                snippet(lines, n), "Scope using and with check to the row owner or tenant.")
        for m in re.finditer(r"grant\s+all\b[^;]*\bto\s+[^;]*\banon\b", text, re.I):
            n = line_of(text, m.start())
            rep.add("high", "sql.grant-anon", "GRANT ALL to the anon role", rel, n, snippet(lines, n),
                    "Grant only what is needed, and rely on RLS policies for row access.")
    for name, (rel, n) in sorted(tables.items()):
        if name not in rls:
            rep.add("high", "sql.no-rls", "Table without Row Level Security: " + name, rel, n, None,
                    "alter table public." + name + " enable row level security; then add policies per operation.")


def check_docker(rel, text, rep):
    lines = text.splitlines()
    name = Path(rel).name.lower()
    if name.startswith(("docker-compose", "compose.")) and name.endswith((".yml", ".yaml")):
        port_rx = re.compile(r"^\s*-\s*[\"']?(?:(\d{1,3}(?:\.\d{1,3}){3}|\[::1\]):)?(\d+):(\d+)(?:/\w+)?[\"']?\s*$")
        for i, ln in enumerate(lines, 1):
            m = port_rx.match(ln)
            if m and m.group(3) in DB_PORTS and m.group(1) not in ("127.0.0.1", "[::1]"):
                rep.add("medium", "docker.db-port", "Database or cache port published to the host", rel, i, ln.strip(),
                        "Remove the ports entry and reach the service over an internal Docker network (or bind to 127.0.0.1).")
            if re.search(r"^\s*privileged:\s*true", ln):
                rep.add("high", "docker.privileged", "Privileged container", rel, i, ln.strip(),
                        "Remove privileged: true; grant only the specific capability needed, if any.")
            if re.search(r"^\s*network_mode:\s*[\"']?host", ln):
                rep.add("medium", "docker.host-network", "Container uses the host network", rel, i, ln.strip(),
                        "Use a bridge network and publish only the web port.")
    elif name == "dockerfile" or name.endswith(".dockerfile"):
        if re.search(r"^\s*FROM\s", text, re.M | re.I) and not re.search(r"^\s*USER\s+(?!root\b)\S+", text, re.M | re.I):
            rep.add("low", "docker.root", "Container runs as root", rel, None, None,
                    "Add a USER instruction with a non-root user.")


def check_server_conf(rel, text, rep):
    lines = text.splitlines()
    name = Path(rel).name.lower()
    for i, ln in enumerate(lines, 1):
        if is_comment(ln):
            continue
        if name.endswith(".conf") and re.search(r"\bautoindex\s+on\b", ln):
            rep.add("medium", "server.autoindex", "Directory listing turned on", rel, i, ln.strip(), "Use autoindex off;")
        if name == ".htaccess" and re.search(r"Options\s+[^\n]*(?<![-\w])\+?Indexes", ln, re.I):
            rep.add("medium", "server.indexes", "Directory listing turned on", rel, i, ln.strip(), "Use Options -Indexes")


def check_cors(rel, text, rep):
    if rel.endswith("config/cors.php"):
        if re.search(r"['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]", text):
            creds = re.search(r"['\"]supports_credentials['\"]\s*=>\s*true", text)
            rep.add("high" if creds else "low", "cors.wildcard", "CORS allows every origin" + (" with credentials" if creds else ""),
                    rel, None, None, "List exact origins in allowed_origins.")
        return
    if not rel.lower().endswith(JS_SUFFIXES):
        return
    any_origin = re.search(r"origin\s*:\s*(?:true|['\"]\*['\"])|Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*", text)
    creds = re.search(r"credentials\s*:\s*true|Access-Control-Allow-Credentials['\"]?\s*[,:]\s*['\"]true", text)
    if any_origin and creds:
        n = line_of(text, any_origin.start())
        rep.add("high", "cors.any-credentials", "CORS allows any origin together with credentials", rel, n,
                snippet(text.splitlines(), n), "Allowlist exact origins; never reflect any origin with credentials.")


SERVER_PATH_RX = re.compile(
    r"(^|/)(?:src/)?app/api/|(^|/)pages/api/|(^|/)route\.[jt]sx?$|(^|/)(?:middleware|proxy)\.[jt]s$"
    r"|(^|/)server/|\.server\.[jt]sx?$|(^|/)actions?\.[jt]sx?$")
USE_CLIENT_RX = re.compile(r"^\s*['\"]use client['\"]", re.M)
USE_SERVER_RX = re.compile(r"['\"]use server['\"]")
AUTH_JS_RX = re.compile(r"getUser\(|getClaims\(|\bauth\(\)|verifySession|requireUser|requireAuth|currentUser|"
                        r"getServerSession|getSession\(|requireAdmin|checkPermission|authorize|requireRole")
VALID_JS_RX = re.compile(r"\.parse\(|safeParse\(|\bz\.|from ['\"]zod['\"]|valibot|\byup\b|validate\(")


def check_js_structure(rel, text, info, rep):
    if not rel.lower().endswith(JS_SUFFIXES):
        return
    lines = text.splitlines()
    head = "\n".join(lines[:15])
    is_client = bool(USE_CLIENT_RX.search(head))
    low = rel.lower()
    in_app_dir = bool(re.search(r"(^|/)(?:src/)?app/", low))
    is_server = (not is_client) and (bool(SERVER_PATH_RX.search(low)) or in_app_dir or "server-only" in text[:3000]
                                    or "createServerClient" in text or bool(USE_SERVER_RX.search(text)))
    if is_server:
        for m in re.finditer(r"\.auth\.getSession\s*\(", text):
            n = line_of(text, m.start())
            rep.add("high", "supabase.getsession-server", "supabase.auth.getSession() used in server code", rel, n,
                    snippet(lines, n), "Use supabase.auth.getClaims() (or getUser() for revocation checks) for auth decisions on the server.")
    if is_client and re.search(r"SERVICE_ROLE|service_role|sb_secret_", text):
        m = re.search(r"SERVICE_ROLE|service_role|sb_secret_", text)
        n = line_of(text, m.start())
        rep.add("high", "supabase.service-role-client", "Service role key referenced in client code", rel, n,
                snippet(lines, n), "The service_role key bypasses RLS. Use it only in server code with server-only env vars.")
    if re.search(r"(?:require\(\s*|from\s+)['\"](?:node:)?child_process['\"]", text):
        for m in re.finditer(r"\bexec(?:Sync)?\s*\(", text):
            n = line_of(text, m.start())
            if not is_comment(lines[n - 1]):
                rep.add("medium", "js.child-process", "Shell command run from Node", rel, n, snippet(lines, n),
                        "Use execFile or spawn with an argument array and no shell: true; never put user input in a command string.")
    if USE_SERVER_RX.search(head) or (USE_SERVER_RX.search(text) and re.search(r"export\s+async\s+function", text)):
        first = USE_SERVER_RX.search(text)
        n = line_of(text, first.start())
        auth_flow = re.search(r"auth\.(?:signIn\w*|signUp|signOut|resetPasswordForEmail|verifyOtp|exchangeCodeForSession)\(", text)
        if not AUTH_JS_RX.search(text) and not auth_flow:
            rep.add("medium", "next.action-no-auth", "Server Actions with no visible auth check", rel, n, snippet(lines, n),
                    "Server Actions are public endpoints. Verify the user and their permission inside each action.")
        if not VALID_JS_RX.search(text):
            rep.add("low", "next.action-no-validation", "Server Actions with no visible input validation", rel, n,
                    snippet(lines, n), "Validate every argument with zod (or similar) inside each action.")


FIND_BY_ID_RX = re.compile(r"\b[A-Z]\w*::(?:find|findOrFail|findOr|findMany)\s*\(\s*\$")
AUTH_PHP_RX = re.compile(
    r"authorize\s*\(|Gate::|->can\s*\(|->cannot\s*\(|['\"]can:|authorizeResource|->user\(\)->\w+\(\)|auth\(\)->user\(\)->\w+\(\)"
    r"|Auth::user\(\)->\w+\(\)|whereBelongsTo|where\(\s*['\"](?:user_id|owner_id|tenant_id|team_id|restaurant_id|branch_id|company_id)['\"]")


def check_laravel(files, info, rep):
    if not info.get("laravel"):
        return
    php = [(rel, t) for rel, t in files if rel.endswith(".php")]
    for rel, text in php:
        if "/Http/Controllers/" not in "/" + rel:
            continue
        m = FIND_BY_ID_RX.search(text)
        if m and not AUTH_PHP_RX.search(text):
            n = line_of(text, m.start())
            rep.add("medium", "laravel.idor", "Record loaded by ID with no visible ownership or permission check",
                    rel, n, snippet(text.splitlines(), n),
                    "Scope the query to the user ($request->user()->orders()->findOrFail($id)) or call Gate::authorize('view', $order). Check route middleware too.")
    hits = []
    for rel, text in php:
        if not rel.startswith("routes/"):
            continue
        for m in re.finditer(r"Route::post\(\s*['\"]/?(?:api/)?(?:auth/)?login['\"]", text):
            end = text.find(";", m.end())
            stmt = text[m.start(): end if end != -1 else m.end() + 300]
            before = text[max(0, m.start() - 600): m.start()]
            if "throttle" in stmt or "throttle" in before:
                continue
            hits.append((rel, line_of(text, m.start()), text))
    if hits and not info.get("fortify"):
        limited = any(re.search(r"RateLimiter::(?:hit|attempt|tooManyAttempts)", t) and "login" in t.lower() for _, t in php)
        if not limited:
            for rel, n, text in hits:
                rep.add("medium", "laravel.login-throttle", "Login route without rate limiting", rel, n,
                        snippet(text.splitlines(), n),
                        "Add ->middleware('throttle:login') with a RateLimiter::for('login', ...) keyed by email and IP.")


# ----------------------------------------------------------------- audit ---

def run_audits(root, rep):
    composer = shutil.which("composer")
    if (root / "composer.lock").exists():
        if not composer:
            rep.notes.append("composer audit skipped: composer is not installed.")
        else:
            try:
                p = subprocess.run([composer, "audit", "--locked", "--format=json", "--no-interaction"], cwd=str(root),
                                   capture_output=True, text=True, timeout=180)
                data = json.loads(p.stdout or "{}")
                adv = data.get("advisories") or {}
                items = []
                if isinstance(adv, dict):
                    for pkg, lst in adv.items():
                        for a in (lst.values() if isinstance(lst, dict) else lst):
                            items.append((pkg, (a.get("severity") or "").lower(), a.get("title") or a.get("cve") or ""))
                for pkg, sev, title in items:
                    level = "high" if sev in ("critical", "high", "") else ("medium" if sev == "medium" else "low")
                    rep.add(level, "audit.composer", "Vulnerable PHP package: " + pkg, "composer.lock", None, title[:150],
                            "Update the package (composer update " + pkg + ") and re-run composer audit.")
                if not items:
                    rep.notes.append("composer audit: no known vulnerable packages.")
            except Exception as exc:
                rep.notes.append("composer audit could not run: " + str(exc)[:120])
    npm = shutil.which("npm")
    if (root / "package-lock.json").exists():
        if not npm:
            rep.notes.append("npm audit skipped: npm is not installed.")
        else:
            try:
                p = subprocess.run([npm, "audit", "--json"], cwd=str(root), capture_output=True, text=True, timeout=180)
                data = json.loads(p.stdout or "{}")
                vulns = data.get("vulnerabilities") or {}
                for name, v in vulns.items():
                    sev = (v.get("severity") or "").lower()
                    level = {"critical": "high", "high": "high", "moderate": "medium"}.get(sev, "low")
                    rep.add(level, "audit.npm", "Vulnerable npm package: " + name + " (" + sev + ")", "package-lock.json",
                            None, None, "Run npm audit fix, or update the parent package that pulls it in.")
                if not vulns and "error" in data:
                    rep.notes.append("npm audit could not run: " + str(data.get("error"))[:120])
                elif not vulns:
                    rep.notes.append("npm audit: no known vulnerable packages.")
            except Exception as exc:
                rep.notes.append("npm audit could not run: " + str(exc)[:120])
    elif (root / "package.json").exists():
        rep.notes.append("npm audit skipped: no package-lock.json (pnpm users: run pnpm audit).")


# ---------------------------------------------------------------- output ---

def render_md(root, rep):
    out = ["# Aegis scan report", "", "Path: `" + str(root) + "`  "]
    out.append("Stack: " + (", ".join(rep.stack) if rep.stack else "not detected") + "  ")
    out.append("Files scanned: " + str(rep.files_scanned))
    out.append("")
    counts = {s: sum(1 for f in rep.findings if f["severity"] == s) for s in RANK}
    out += ["| Severity | Findings |", "|---|---|"]
    for s in ("high", "medium", "low", "info"):
        out.append("| " + s.capitalize() + " | " + str(counts[s]) + " |")
    out.append("")
    if not rep.findings:
        out += ["No findings. That means none of the known patterns matched, not that the site is secure.", ""]
    for s in ("high", "medium", "low", "info"):
        group = [f for f in rep.findings if f["severity"] == s]
        if not group:
            continue
        out += ["## " + s.capitalize(), ""]
        for i, f in enumerate(group, 1):
            where = f["file"] or ""
            if f["line"]:
                where += ":" + str(f["line"])
            out.append(str(i) + ". **" + f["title"] + "** (`" + f["rule"] + "`)" + (" in `" + where + "`" if where else ""))
            if f["snippet"]:
                out.append("   - Code: `" + f["snippet"].replace("`", "'") + "`")
            if f["fix"]:
                out.append("   - Fix: " + f["fix"])
        out.append("")
    if rep.suppressed:
        out.append("More findings were hidden after " + str(rep.max_per_rule) + " per rule: " +
                   ", ".join(k + " +" + str(v) for k, v in sorted(rep.suppressed.items())) + ".")
        out.append("")
    if rep.notes:
        out += ["## Notes", ""] + ["- " + n for n in rep.notes] + [""]
    out += ["## What this scan can't see", "",
            "- Business logic: prices, refunds, state changes, and multi-step flows.",
            "- Authorization done in places it can't infer, and checks that exist but are wrong.",
            "- Live server settings. Run aegis_probe.py on a site you own for those.",
            "- Confirm every finding in the code before reporting it."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Aegis static security scan for website projects.")
    ap.add_argument("--path", default=".", help="project folder to scan (default: current folder)")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out", help="write the report to this file instead of the screen")
    ap.add_argument("--audit", action="store_true", help="also run composer audit and npm audit")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    ap.add_argument("--max-per-rule", type=int, default=15)
    args = ap.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print("Not a folder: " + str(root), file=sys.stderr)
        return 2
    rep = Report(args.max_per_rule)
    info = detect_stack(root, rep)
    tracked = git_tracked(root)

    files, sql_files = [], []
    for p, rel in walk(root, info["laravel"]):
        if not wanted(p):
            continue
        text = read_text(p)
        if text is None:
            continue
        rep.files_scanned += 1
        name = p.name.lower()
        lines = text.splitlines()
        if is_env_name(name):
            example = is_example_env(name)
            if not example:
                check_env_file(rel, text, rep, info["laravel"])
            else:
                scan_secrets(rel, text, lines, rep, example_env=True)
            for rule in RULES:
                if rule.rid == "env.public-secret":
                    for m in rule.rx.finditer(text):
                        n = line_of(text, m.start())
                        rep.add(rule.sev, rule.rid, rule.title, rel, n, snippet(lines, n), rule.fix)
            continue
        files.append((rel, text))
        scan_secrets(rel, text, lines, rep)
        for rule in RULES:
            if not rule.applies(rel):
                continue
            for m in rule.rx.finditer(text):
                n = line_of(text, m.start())
                ln = lines[n - 1] if n <= len(lines) else ""
                if rule.skip_comments and is_comment(ln):
                    continue
                if rule.exclude and rule.exclude.search(m.group(0)):
                    continue
                if rule.require and not rule.require.search(ln):
                    continue
                rep.add(rule.sev, rule.rid, rule.title, rel, n, snippet(lines, n), rule.fix)
        if name.endswith(".sql"):
            sql_files.append((rel, text))
        check_docker(rel, text, rep)
        check_server_conf(rel, text, rep)
        check_cors(rel, text, rep)
        check_js_structure(rel, text, info, rep)

    check_git_env(root, tracked, rep)
    check_public_files(root, tracked, rep)
    check_dependencies(root, info, rep)
    check_sql(sql_files, info, rep)
    check_laravel(files, info, rep)
    if args.audit:
        run_audits(root, rep)

    rep.findings.sort(key=lambda f: (-RANK[f["severity"]], f["file"] or "", f["line"] or 0))
    if args.format == "json":
        payload = {"path": str(root), "stack": rep.stack, "files_scanned": rep.files_scanned,
                   "findings": rep.findings, "suppressed": rep.suppressed, "notes": rep.notes}
        text = json.dumps(payload, indent=2)
    else:
        text = render_md(root, rep)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print("Report written to " + args.out)
    else:
        sys.stdout.write(text if sys.stdout.encoding and sys.stdout.encoding.lower().startswith("utf")
                         else text.encode("ascii", "replace").decode("ascii"))
    if args.fail_on == "none":
        return 0
    threshold = RANK[args.fail_on]
    return 1 if any(RANK[f["severity"]] >= threshold for f in rep.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
