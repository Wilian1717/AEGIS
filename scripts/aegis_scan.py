#!/usr/bin/env python3
"""
Aegis scan: a static security check for website projects.

Reads a project folder and reports common security mistakes in Laravel,
Next.js, React, Supabase, Node, and Docker setups, each with file:line and a
fix. It only reads files and sends nothing anywhere. With --audit it also runs
`composer audit` and `npm audit` when those tools are installed.

Python 3.8+, standard library only.

Usage:
  python aegis_scan.py [--path .] [--format md|json|sarif] [--out FILE] [--audit]
                       [--fail-on high|medium|low|none] [--max-per-rule 15]
                       [--ignore-file FILE] [--no-ignore]

Exit code: 1 if any finding is at or above --fail-on (default: high), else 0.
Findings are leads to confirm in the code, not verdicts.

Accepted risks go in .aegisignore in the scanned folder, one per line:
  rule | path glob | expires (YYYY-MM-DD) | reason
  laravel.idor | app/Http/Controllers/Admin/* | 2027-06-30 | admin only, routes use can:admin
Hidden findings don't count for --fail-on. After the date they count again.
"""

import argparse
import bisect
import base64
import datetime
import fnmatch
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

VERSION = "2.2"
RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}

SKIP_DIR_NAMES = {
    ".git", "node_modules", "vendor", ".next", ".nuxt", ".svelte-kit", ".output",
    "dist", "build", "out", "coverage", ".turbo", ".vercel", ".netlify", ".idea",
    ".vscode", "__pycache__", ".venv", "venv", ".cache", ".parcel-cache",
    ".pnpm-store", ".yarn", "bower_components", "aegis-workspace", "target", "obj", ".gradle",
}
LARAVEL_SKIP_PREFIXES = (
    "storage/", "bootstrap/cache/", "public/build/", "public/vendor/",
)
SCAN_SUFFIXES = (
    ".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".astro", ".html", ".htm", ".twig", ".sql", ".yml", ".yaml", ".json", ".conf",
    ".ini", ".toml", ".py", ".rb", ".go", ".sh", ".xml", ".jinja", ".jinja2", ".j2",
    ".erb", ".java", ".kt", ".properties", ".cs", ".cshtml", ".razor", ".rules",
)
SCAN_NAMES = {"dockerfile", ".htaccess", "caddyfile", "procfile"}
LOCK_NAMES = {"package-lock.json", "composer.lock", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
MAX_BYTES = 1_500_000
JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
PHP_SUFFIXES = (".php",)
PY_SUFFIXES = (".py",)
PY_TEMPLATE_SUFFIXES = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".djhtml")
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
        self.ignore = None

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
    """A regex rule. `check(match, text, info)` can look around a match and return
    "skip" (it is safe), a (severity, title, fix) tuple (a weaker lead), or None (keep it)."""

    def __init__(self, rid, sev, title, pattern, fix, suffixes=None, path=None,
                 exclude=None, require=None, flags=0, skip_comments=True, skip_path=None, check=None):
        self.rid, self.sev, self.title, self.fix = rid, sev, title, fix
        self.rx = re.compile(pattern, flags)
        self.suffixes = suffixes
        self.path = re.compile(path) if path else None
        self.skip_path = re.compile(skip_path) if skip_path else None
        self.exclude = re.compile(exclude, flags) if exclude else None
        self.require = re.compile(require, flags) if require else None
        self.skip_comments = skip_comments
        self.check = check

    def applies(self, rel):
        low = rel.lower()
        if self.suffixes and not low.endswith(self.suffixes):
            return False
        if self.path and not self.path.search(rel):
            return False
        if self.skip_path and self.skip_path.search(rel):
            return False
        return True


# Escaped output checks: these cut false alarms on output that is already safe.
FIXED_STRINGS_RX = re.compile(r"""^\s*(?:'[^'\\]*'|"[^"\\$]*")(?:\s*\.\s*(?:'[^'\\]*'|"[^"\\$]*"))*\s*$""")
ESCAPE_CALL_RX = re.compile(r"(?<![\w$>:])e\(|htmlspecialchars\(")
TESTS_PATH = r"(^|/)tests?/"


def escaped_where_assigned(text, var, key):
    """True when $var (or its 'key' entry) is built with e() where it is assigned in the same file."""
    for m in re.finditer(r"\$" + re.escape(var) + r"\s*=(?![=>])", text):
        end = text.find(";", m.end())
        stmt = text[m.end(): end if end != -1 else len(text)]
        if key:
            if re.search(r"['\"]" + re.escape(key) + r"['\"]\s*=>\s*(?:nl2br\(\s*)?e\(", stmt):
                return True
        elif re.match(r"\s*(?:nl2br\(\s*)?e\(", stmt):
            return True
    return False


def blade_check(m, text, info):
    expr = m.group(1).strip()
    if FIXED_STRINGS_RX.match(expr) or re.match(r"(?:nl2br\(\s*)?e\(", expr):
        return "skip"
    if re.match(r"\$\w+(?:->\w+)+$", expr):
        if info.get("purifier"):
            return ("low", "Unescaped Blade output in a project that uses HTML Purifier",
                    "Check that this field is cleaned with clean() when it is saved, or clean it here with {!! clean($value) !!}.")
        return None
    v = re.match(r"\$(\w+)((?:\[[^\]]*\])*)$", expr)
    if v:
        keys = re.findall(r"\[\s*['\"](\w+)['\"]\s*\]", v.group(2))
        return "skip" if escaped_where_assigned(text, v.group(1), keys[-1] if keys else None) else None
    c = re.match(r"\$(\w+)\s*\(", expr)
    if c:
        d = re.search(r"\$" + re.escape(c.group(1)) + r"\s*=\s*(?:static\s+)?(?:function|fn)\b", text)
        if d and ESCAPE_CALL_RX.search(text, d.end(), d.end() + 800):
            return ("low", "Unescaped Blade output from a helper that escapes",
                    "The helper calls e(). Check that it escapes every part of its input before it adds any HTML.")
        return None
    if ESCAPE_CALL_RX.search(expr):
        return ("low", "Unescaped Blade output built from escaped parts",
                "Check that every part is passed through e() before it is joined with HTML.")
    return None


def csp_check(m, text, info):
    """'unsafe-inline' is ignored by modern browsers when the directive also has a nonce, a hash, or strict-dynamic."""
    stop = re.search(r"[;\n\"`]", text[m.end(): m.end() + 400])
    directive = text[m.start(): m.end() + (stop.start() if stop else 0)]
    if re.search(r"'nonce-|'sha(?:256|384|512)-|'strict-dynamic'", directive):
        return "skip"
    return None


def xhtml_check(m, text, info):
    q = re.match(r"\s*([\"'])(.*?)\1", text[m.end(): m.end() + 300], re.S)
    if not q:
        return None
    ident = re.search(r"([A-Za-z_$][\w$]*)\s*$", q.group(2).strip())
    if not ident:
        return None
    name = re.escape(ident.group(1))
    # Defined in the same file only as fixed strings, for example  privacyNote: 'By sending...'
    defs = re.findall(r"(?<![\w$.\-])" + name + r"\s*:\s*(\S)", text)
    if defs and all(ch in "'\"" for ch in defs):
        return "skip"
    # Built on the server with e(), for example  'title' => e($slide->title), then passed in with @js()
    if re.search(r"['\"]" + name + r"['\"]\s*=>\s*(?:nl2br\(\s*)?e\(", text):
        return "skip"
    return None


# Node (Express, NestJS) checks. Facts checked on 2026-12-24 against expressjs.com, docs.nestjs.com
# (source in github.com/nestjs/docs.nestjs.com) and the README of each package.
# Test code (tests/, e2e/, __tests__/, *.spec.ts, *.test.js) may take shortcuts on purpose.
NODE_TEST_PATH = r"(^|/)(?:tests?|e2e|__tests__)/|\.(?:spec|test|e2e-spec)\.[cm]?[jt]sx?$"
EXPRESS_SESSION_RX = re.compile(r"""require\(\s*['"]express-session['"]\s*\)|from\s+['"]express-session['"]""")


def call_args(text, open_paren):
    """The text inside the parentheses that start at open_paren (or up to 2,000 characters)."""
    depth, end = 0, min(len(text), open_paren + 2000)
    for i in range(open_paren, end):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
    return text[open_paren + 1:end]


def session_check(m, text, info):
    # Only express-session: NextAuth also has session({ session, token }) callbacks.
    return None if EXPRESS_SESSION_RX.search(text) else "skip"


def session_store_check(m, text, info):
    if not EXPRESS_SESSION_RX.search(text):
        return "skip"
    return "skip" if re.search(r"\bstore\s*:", call_args(text, m.end() - 1)) else None


def send_file_check(m, text, info):
    # With the root option, send() refuses paths that climb out of it, so this is only a lead.
    if re.search(r"\broot\s*:", call_args(text, m.end() - 1)):
        return ("low", "File path from the request, served with a root folder",
                "The root option blocks ../ but not every file inside root. Map the request value to an allowlist of file names.")
    return None


def error_stack_check(m, text, info):
    # Only the current statement: from the last ; before the match.
    before = text[max(0, m.start() - 300):m.start()].rsplit(";", 1)[-1]
    if not re.search(r"\b(?:res|reply|response)\s*\.", before + m.group(0)):
        return "skip"
    if re.search(r"NODE_ENV|isProduction|isDev", before):
        return ("low", "Error stack sent to the client outside production",
                "Make sure this branch never runs in production, and log the stack on the server instead.")
    return None


def validation_pipe_check(m, text, info):
    return "skip" if re.search(r"\bwhitelist\s*:\s*true", call_args(text, m.end() - 1)) else None


def jwt_verify_check(m, text, info):
    return "skip" if re.search(r"\balgorithms\s*:", call_args(text, m.end() - 1)) else None


def multer_check(m, text, info):
    return "skip" if re.search(r"\blimits\s*:", call_args(text, m.end() - 1)) else None


# Python (Django, FastAPI, Flask) checks. Facts checked on 2026-12-24 against docs.djangoproject.com,
# fastapi.tiangolo.com, flask.palletsprojects.com, docs.python.org, and the projects' GitHub sources.
PY_TEST_PATH = r"(^|/)(?:tests?|__tests__)/|(^|/)(?:test_[^/]*|[^/]*_tests?|conftest)\.py$"
# Settings meant only for a developer's machine (settings/dev.py, local_settings.py, test_settings.py).
PY_DEV_PATH = (r"(^|/)(?:[^/]*[_.-])?(?:dev|development|local|test|testing|example|sample)(?:[_.-][^/]*)?\.py$"
               r"|(^|/)(?:dev|local|tests?)/")
PY_FSTRING_OPEN = re.compile(r"""(?:[rR]?[fF]|[fF][rR])("{3}|'{3}|"|')""")
PY_FORMATTED_STR = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*')\s*(?:%\s*[\w(\[{]|\.format\s*\(|\+\s*[\w(])""")


def py_built_string(arg):
    """True if a call's first argument is a string built from variables: an f-string with a
    {value}, or a string followed by %, .format(), or +."""
    s = arg.lstrip()
    m = PY_FSTRING_OPEN.match(s)
    if m:
        quote = m.group(1)
        end = s.find(quote, m.end())
        body = s[m.end(): end if end != -1 else m.end() + 500]
        return bool(re.search(r"(?<!\{)\{(?!\{)", body))
    return bool(PY_FORMATTED_STR.match(s))


def py_sql_check(m, text, info):
    return None if py_built_string(call_args(text, m.end() - 1)) else "skip"


def py_shell_check(m, text, info):
    args = call_args(text, m.end() - 1)
    name = m.group(0)
    uses_shell = name.startswith("os.") or "getoutput" in name or "getstatusoutput" in name \
        or re.search(r"\bshell\s*=\s*True", args)
    return None if uses_shell and py_built_string(args) else "skip"


def py_debug_check(m, text, info):
    if "run" in m.group(0):
        args = call_args(text, text.index("(", m.start()))
        if re.search(r"""\bhost\s*=\s*["']0\.0\.0\.0["']""", args):
            return ("high", "Debugger reachable from the network (debug=True with host 0.0.0.0)",
                    "The Werkzeug debugger runs any Python code from the browser. Never use debug=True outside your own "
                    "machine, and never the development server in production.")
    return None


PY_GETTEXT_RX = re.compile(r"^(?:_|gettext|gettext_lazy|ugettext|ugettext_lazy|pgettext|pgettext_lazy)\s*\((.*)\)\s*,?$", re.S)


def py_literal_args(args):
    s = args.strip()
    g = PY_GETTEXT_RX.match(s)  # a translated fixed string: mark_safe(_("...<strong>...</strong>"))
    if g:
        s = g.group(1).strip()
    return bool(re.fullmatch(r"""(?:[rRbBuU]?("{3}|'{3}|"|')(?:(?!\1).)*\1\s*)+""", s, re.S))


def py_mark_safe_check(m, text, info):
    args = call_args(text, m.end() - 1).strip()
    if not args or py_literal_args(args) or re.match(r"(?:format_html|escape|conditional_escape|render_to_string)\s*\(", args):
        return "skip"
    return None


def py_template_safe_check(m, text, info):
    g = m.group(0)
    if re.search(r"tojson|json_script", g):
        return "skip"
    if "autoescape" in g:
        # Plain text templates (password reset emails) turn escaping off on purpose.
        if not re.search(r"<[a-zA-Z!/]", text):
            return ("low", "Escaping off in a plain text template", "Fine for plain text email. Keep HTML out of this template.")
        return None
    if re.search(r"\{\{\s*[\w.]*html\s*\||\|\s*(?:striptags|escape|force_escape)\b[^}]*\|\s*safe\b|help_text\s*\|", g):
        return ("low", "Template prints probably-safe HTML without escaping",
                "The name or filters suggest HTML built or cleaned on the server. Check where it comes from: if users or "
                "admins can write it, clean it with nh3 or bleach before it is stored.")
    return None


def py_jinja_check(m, text, info):
    if "jinja2" not in text:
        return "skip"
    args = call_args(text, m.end() - 1)
    if re.search(r"\bautoescape\s*=\s*False\b", args):
        return ("medium", "Jinja autoescaping turned off", "Use autoescape=select_autoescape() so HTML templates escape values.")
    if re.search(r"\bautoescape\s*=", args):
        return "skip"
    return None


def py_fields_all_check(m, text, info):
    return None if re.search(r"ModelForm|Serializer\b|ModelSerializer|forms\.Form", text) else "skip"


def py_tar_check(m, text, info):
    if "tarfile" not in text:
        return "skip"
    return "skip" if re.search(r"\bfilter\s*=", call_args(text, m.end() - 1)) else None


# WordPress (facts checked 2026-12-24 in the WordPress handbooks and the WordPress/WordPress source)
REQUEST_VAR = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
PHP_PASS_THROUGH = {"wp_unslash", "stripslashes", "stripslashes_deep", "trim", "urldecode", "rawurldecode", "strval",
                    "base64_decode", "html_entity_decode", "sprintf", "vsprintf", "implode", "join", "strtolower",
                    "strtoupper", "ucfirst", "ucwords", "substr", "nl2br", "str_replace", "wp_kses_stripslashes"}
PHP_OUTPUT_CALLS = {"printf", "vprintf", "print_r", "var_dump", "die", "exit", "wp_die", "_e"}
WP_SQL_SAFE_CALLS = {"absint", "intval", "floatval", "count", "esc_like", "sanitize_sql_orderby", "sanitize_key"}
WP_WRITE_RX = re.compile(
    r"\$wpdb\s*->\s*(?:insert|update|delete|replace|query)\s*\(|\b(?:update_option|add_option|delete_option|update_site_option"
    r"|update_post_meta|add_post_meta|delete_post_meta|update_user_meta|add_user_meta|delete_user_meta|wp_insert_post"
    r"|wp_update_post|wp_delete_post|wp_trash_post|wp_insert_user|wp_update_user|wp_delete_user|wp_set_password|set_role"
    r"|add_role|add_cap|wp_set_object_terms|wp_insert_term|wp_delete_attachment|move_uploaded_file|wp_handle_upload"
    r"|media_handle_upload|file_put_contents|unlink|wp_mail|switch_theme|activate_plugin)\s*\(")
WP_NONCE_RX = re.compile(r"\b(?:check_ajax_referer|wp_verify_nonce|check_admin_referer)\s*\(")
IS_ADMIN_DENY_RX = re.compile(r"if\s*\(\s*!\s*is_admin\s*\(\s*\)\s*\)\s*\{?\s*(?:wp_die|die|exit|wp_send_json_error"
                              r"|status_header\s*\(\s*403)\b")
WP_CAP_RX = re.compile(r"\b(?:current_user_can|user_can|current_user_can_for_site)\s*\(")


def php_strip_single(s):
    """Blank single-quoted PHP strings that hold a $ (variables there are plain text, not values).
    Double-quoted strings are kept whole, quotes inside them included."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c in "'\"":
            j = i + 1
            while j < len(s) and s[j] != c:
                j += 2 if s[j] == "\\" else 1
            out.append(s[i:j + 1] if c == '"' or "$" not in s[i:j + 1] else "''")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def php_split_args(args):
    """Split call arguments at top-level commas (outside strings, (), and [])."""
    parts, depth, cur, i = [], 0, 0, 0
    while i < len(args):
        c = args[i]
        if c in "'\"":
            j = i + 1
            while j < len(args) and args[j] != c:
                j += 2 if args[j] == "\\" else 1
            i = j
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(args[cur:i])
            cur = i + 1
        i += 1
    parts.append(args[cur:])
    return [p.strip() for p in parts]


def php_wrappers(text, start, pos):
    """Names of the calls around pos, innermost first, looking back no further than start."""
    names, depth = [], 0
    for i in range(pos - 1, start - 1, -1):
        c = text[i]
        if c == ")":
            depth += 1
        elif c == "(":
            if depth:
                depth -= 1
            else:
                m = re.search(r"([A-Za-z_]\w*)\s*$", text[max(start, i - 60):i])
                names.append(m.group(1) if m else "")
    return names


def php_marks(text):
    """php_code_marks for this text, cached for the file being scanned."""
    if _PHP_MARKS.get("text") is not text:
        marks, pairs = php_code_marks(text)
        _PHP_MARKS.update(text=text, marks=marks, pairs=pairs)
    return _PHP_MARKS["marks"], _PHP_MARKS["pairs"]


_PHP_MARKS = {}


def php_statement_start(text, pos):
    """Where the PHP statement holding pos begins. Only the current PHP block is parsed, because the
    HTML around it in a template can hold apostrophes that look like strings. Returns pos in HTML."""
    i, tag = max((text.rfind(t, 0, pos), t) for t in ("<?php", "<?=", "?>"))
    if i != -1 and tag == "?>":
        return pos
    start = 0 if i == -1 else i + (0 if tag == "<?=" else len(tag))
    marks = php_code_marks(text[start:pos])[0]
    return start + marks[-1] + 1 if marks else start


def first_real_wrapper(names):
    return next((n for n in names if n not in PHP_PASS_THROUGH), None)


def echo_request_check(m, text, info):
    """$_GET and friends inside echo, print, or <?= with no escaping function around them."""
    start = php_statement_start(text, m.start())
    head = text[start:m.start()].lstrip()
    if not re.match(r"(?:<\?=|echo\b|print\b|(?:printf|vprintf|wp_die|die|exit|_e)\s*\()", head):
        return "skip"
    if re.search(r"\(\s*(?:int|integer|float|bool)\s*\)\s*$|(?:[=!]==?|<=?|>=?|&&|\|\|)\s*$", head):
        return "skip"
    wrapper = first_real_wrapper(php_wrappers(text, start, m.start()))
    if wrapper and wrapper not in PHP_OUTPUT_CALLS:
        return "skip"
    close = text.find("]", m.end())
    if close != -1 and re.match(r"\s*(?:[=!]==?|<=?|>=?|&&|\|\|)", text[close + 1:close + 8]):
        return "skip"
    return None


WP_BUILDER_CALL_RX = re.compile(r"(?:\$this\s*->\s*|self::|static::|\$\w+\s*->\s*|[A-Z]\w*::)?[A-Za-z_]\w*\s*\((?:[^()]|\([^()]*\))*\)")
WP_TERNARY_TEST_RX = re.compile(r"\(\s*[^()]*?(?:===|!==|==|!=|<=|>=)[^()]*?\)\s*\?")
WP_REVIEWED_RX = re.compile(r"phpcs:(?:ignore|disable)(?:[^\n]*WordPress\.DB\.PreparedSQL|[ \t]*(?:--|\r?$))", re.M)


def wp_assignments(body, name):
    """Right-hand sides of $name = ... and $name .= ... in body."""
    return [a.group(1) for a in re.finditer(r"\$" + name + r"\s*\.?=(?![=>])\s*([^;]*);", body)]


def wp_sql_expr(expr, body="", depth=0):
    """'high', 'low', or None for the variables in one SQL expression. A plain variable is traced
    to what was assigned to it earlier in the same function (two levels deep)."""
    expr = php_strip_single(expr)
    if re.search(r"\$wpdb\s*->\s*prepare\s*\(", expr):
        return None
    expr = WP_TERNARY_TEST_RX.sub("", expr)
    worst = None
    for v in re.finditer(r"\$(\w+)((?:\s*->\s*\w+|\s*\[\s*['\"]?\w*['\"]?\s*\])*)", expr):
        token = v.group(0)
        if v.group(1) == "wpdb" or re.search(r"table|prefix|placeholder|charset|collate", token, re.I):
            continue
        before = expr[:v.start()]
        if re.search(r"\(\s*(?:int|integer|float)\s*\)\s*$|array_map\s*\(\s*['\"](?:absint|intval)['\"]", before):
            continue
        wrapper = first_real_wrapper(php_wrappers(expr, 0, v.start()))
        if wrapper in WP_SQL_SAFE_CALLS:
            continue
        if wrapper == "esc_sql":
            worst = worst or "low"
            continue
        rhs = wp_assignments(body, v.group(1)) if body and depth < 2 and not v.group(2) else []
        if rhs and not v.group(1).startswith("_"):
            # A value returned by a builder function or method can't be judged here, so it is left alone.
            traced = [None if WP_BUILDER_CALL_RX.fullmatch(r.strip()) else wp_sql_expr(r, body, depth + 1) for r in rhs]
            if "high" not in traced:
                worst = worst or ("low" if "low" in traced else None)
                continue
        return "high"
    return worst


def wp_sql_check(m, text, info):
    parts = php_split_args(call_args(text, m.end() - 1))
    query = parts[0] if parts else ""
    body = text[max(0, m.start() - 4000):m.start()]
    fn = body.rfind("function ")
    body = body[fn:] if fn != -1 else body
    one_var = re.fullmatch(r"\$(\w+)", query)
    if one_var:
        rhs = wp_assignments(body, one_var.group(1))
        if not rhs or all(WP_BUILDER_CALL_RX.fullmatch(r.strip()) for r in rhs):
            return "skip"
        query = " . ".join(rhs)
    verdict = wp_sql_expr(query, body)
    if verdict is None:
        return "skip"
    end = text.find("\n", text.find(";", m.end()))
    line_start = text.rfind("\n", 0, m.start())
    here = text[text.rfind("\n", 0, max(line_start, 0)) + 1:end if end != -1 else len(text)]  # this line and the one above
    disabled = body.rfind("phpcs:disable") > body.rfind("phpcs:enable") and WP_REVIEWED_RX.search(body[body.rfind("phpcs:disable"):])
    if verdict == "high" and (WP_REVIEWED_RX.search(here) or disabled):
        return ("low", "SQL with variables, marked as reviewed (phpcs:ignore PreparedSQL)",
                "Someone marked this query as safe for the WordPress coding standards check. Confirm every variable in it "
                "is an integer, a placeholder list, or a fixed allowlisted name; anything else needs $wpdb->prepare().")
    if verdict == "low":
        return ("low", "SQL built with esc_sql() instead of prepare()",
                "esc_sql() is safe only inside quotes. Use $wpdb->prepare() with %d, %s, or %i placeholders instead.")
    return None


def wp_rest_check(m, text, info):
    args = call_args(text, m.end() - 1)
    if "permission_callback" not in args:
        parts = php_split_args(args)
        if len(parts) >= 3 and not re.match(r"(?:array\s*\(|\[)", parts[2]):
            if "permission_callback" in text:
                return "skip"
            return ("low", "REST route options are built elsewhere: check they set permission_callback",
                    "Every route needs a permission_callback. Without one the route is open to anyone; WordPress "
                    "only logs a _doing_it_wrong notice (since 5.5).")
        return None
    if (re.search(r"permission_callback['\"]\s*=>\s*['\"]__return_true['\"]", args)
            and re.search(r"WP_REST_Server::(?:CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)|['\"]methods['\"]\s*=>\s*['\"]"
                          r"[^'\"]*(?:POST|PUT|PATCH|DELETE)", args, re.I)):
        return ("medium", "Public REST route that changes data (permission_callback is __return_true)",
                "__return_true is right only for read-only public routes. Check current_user_can() with the capability "
                "the action needs, and verify the nonce for cookie logins.")
    return "skip"


def php_function_body(text, name):
    """The body of function `name` in this file, or None."""
    m = re.search(r"function\s+&?" + re.escape(name) + r"\s*\(", text)
    if not m:
        return None
    pairs = php_marks(text)[1]
    marks = php_marks(text)[0]
    k = bisect.bisect_left(marks, m.end())
    while k < len(marks) and text[marks[k]] != "{":
        if text[marks[k]] == ";":
            return None
        k += 1
    if k == len(marks):
        return None
    brace = marks[k]
    return text[brace:pairs[brace] + 1] if brace in pairs else None


def wp_hook_check(m, text, info):
    """AJAX and admin-post handlers that change data without a nonce or a capability check."""
    parts = php_split_args(call_args(text, text.index("(", m.start())))
    if len(parts) < 2:
        return "skip"
    handler = parts[1]
    if re.match(r"(?:static\s+)?(?:function|fn)\b", handler):
        body = handler
    else:
        names = re.findall(r"['\"]([A-Za-z_]\w*)['\"]", handler)
        body = php_function_body(text, names[-1]) if names else None
    if not body or not WP_WRITE_RX.search(body):
        return "skip"
    nonce, cap = WP_NONCE_RX.search(body), WP_CAP_RX.search(body)
    public = "nopriv" in m.group(1)
    if public:
        if nonce or cap:
            return "skip"
        return ("medium", "Logged-out visitors can change data through this action, with no nonce check",
                "wp_ajax_nopriv_ and admin_post_nopriv_ handlers run for anyone. Make sure that is intended, verify a "
                "nonce (check_ajax_referer), validate every field, and rate-limit it.")
    if not nonce and not cap:
        return None
    if not nonce:
        return ("medium", "Action changes data without a nonce check (CSRF)",
                "Add check_ajax_referer('my_action') (or check_admin_referer for forms) at the top of the handler, "
                "so another site can't trigger it in a logged-in admin's browser.")
    if not cap:
        if re.search(r"\bis_admin\s*\(", body):
            if IS_ADMIN_DENY_RX.search(body):
                return "skip"  # wp.is-admin-auth reports the line itself
            return ("medium", "is_admin() used as a permission check",
                    "is_admin() is true for every admin-ajax.php request, even from a subscriber. Check "
                    "current_user_can('the_capability') instead.")
        return ("low", "Action has a nonce but no capability check",
                "A nonce is not a permission check. Any logged-in user (even a subscriber) can call this. Add "
                "current_user_can() unless every user may do it.")
    return "skip"


def unserialize_check(m, text, info):
    args = call_args(text, m.end() - 1)
    if re.search(REQUEST_VAR, args) or re.search(r"function\s+&?$", text[max(0, m.start() - 20):m.start()]):
        return "skip"
    if re.search(r"allowed_classes['\"]\s*=>\s*false", args):
        return "skip"
    if "allowed_classes" in args:
        return ("low", "unserialize() limited to a list of classes",
                "Safer than plain unserialize(), but the listed classes can still be abused if the data is user-controlled. "
                "Prefer json_decode().")
    return None


def raw_upload_check(m, text, info):
    if not info.get("wordpress"):
        return "skip"
    if re.search(r"wp_check_filetype|wp_handle_upload|media_handle_upload|finfo_|mime_content_type", text):
        return "skip"
    return None



# Rails, Spring, ASP.NET Core, Go, and Firebase (short notes, facts checked 2026-12-24)
RB_SUFFIXES = (".rb", ".erb")
JVM_SUFFIXES = (".java", ".kt")
SPRING_CONF = (".properties", ".yml", ".yaml")
CS_SUFFIXES = (".cs", ".cshtml", ".razor")
GO_SUFFIXES = (".go",)
OTHER_TEST_PATH = r"(^|/)(?:tests?|spec|src/test)/|_test\.go$|_spec\.rb$|(^|/)[^/]*\.Tests?/|Tests?\.cs$"
SPRING_DEV_PATH = r"(^|/)application-(?:dev|local|test)[\w-]*\.(?:properties|ya?ml)$|(^|/)src/test/"
WEB_GO_RX = re.compile(r"http\.ResponseWriter|\*gin\.Context|echo\.Context|\*fiber\.Ctx")


def literal_only_check(m, text, info):
    """Skip when the value is a fixed string with no interpolation, or (in a template) when the match is plain text."""
    ls = text.rfind("\n", 0, m.start()) + 1
    le = text.find("\n", m.end())
    line = text[ls:le if le != -1 else len(text)]
    if "<%" in text and "<%" not in line and "%>" not in line and m.group(0).startswith("raw"):
        return "skip"
    if re.match(r"""\s*\(?\s*(?:"[^"#{\n]*"|'[^'\n]*')\s*(?:\)|%>|$)""", text[m.end():m.end() + 300]):
        return "skip"
    head = text[max(0, m.start() - 200):m.start()]
    if ".html_safe" in m.group(0) and re.search(r"""(?:"[^"#\n]*"|'[^'\n]*')\s*$""", head):
        return "skip"
    return None


def rails_safe_check(m, text, info):
    """Fixed strings are skipped. Joined helper output and lines marked reviewed for RuboCop are Low leads."""
    if literal_only_check(m, text, info) == "skip":
        return "skip"
    ls = text.rfind("\n", 0, m.start()) + 1
    le = text.find("\n", m.end())
    line = text[ls:le if le != -1 else len(text)]
    if "Rails/OutputSafety" in line:
        return ("low", "Output marked safe, reviewed for RuboCop (Rails/OutputSafety)",
                "Someone marked this as safe. Confirm no user-written text reaches it unescaped.")
    if re.search(r"\bjoin(?:\([^)]*\))?\s*\.html_safe|\}\s*\.html_safe", line):
        return ("low", "Joined output marked safe",
                "Fine when every piece comes from tag helpers (link_to, content_tag) that escape their text. Use safe_join, "
                "which escapes plain strings, instead of join.html_safe.")
    return None


def rails_shell_check(m, text, info):
    """A backtick inside a double-quoted string is Markdown, not a command."""
    if m.group(0).startswith("`"):
        before = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if len(re.findall(r'(?<!\\)"', before)) % 2:
            return "skip"
    return None


def rails_send_file_check(m, text, info):
    """params used only to look up a record (find, find_by) is the safe way."""
    uses = len(re.findall(r"params\[", m.group(0)))
    lookups = len(re.findall(r"\.find(?:_by)?\s*\(\s*(?:id:\s*)?params\[", m.group(0)))
    return "skip" if uses == lookups else None


def dev_exception_check(m, text, info):
    return "skip" if "IsDevelopment()" in text[max(0, m.start() - 400):m.start()] else None


def go_template_check(m, text, info):
    return None if WEB_GO_RX.search(text) else "skip"


def go_shell_check(m, text, info):
    args = call_args(text, text.index("(", m.start()))
    if re.search(r"fmt\.Sprintf\s*\(|\"\s*\+|\+\s*\"", args):
        return None
    return ("medium", "Command run through a shell",
            "Run the program directly: exec.Command(\"convert\", path, \"out.png\"). A shell string makes quoting every "
            "value your job.")


def go_rand_check(m, text, info):
    return None if re.search(r'"math/rand(?:/v2)?"', text) and '"crypto/rand"' not in text else "skip"


def go_server_check(m, text, info):
    if m.group(0).startswith("http.Server"):
        body = text[m.end():m.end() + 800].split("\n}", 1)[0]
        return "skip" if re.search(r"ReadHeaderTimeout|ReadTimeout", body) else None
    return None


def firebase_rules_check(m, text, info):
    methods = m.group(1)
    if re.search(r"\b(?:write|create|update|delete)\b", methods):
        return None
    return ("low", "Firebase rules let anyone read",
            "Fine only for data meant to be public (a product catalog). Everything else needs request.auth checks, "
            "such as request.auth.uid == userId.")


def firebase_any_user_check(m, text, info):
    block = text[max(0, m.start() - 400):m.start()]
    return None if re.search(r"=\*\*\}", block[block.rfind("match "):] if "match " in block else "") else "skip"


def rtdb_check(m, text, info):
    if m.group(1) == "write":
        return None
    return ("low", "Realtime Database rules let anyone read", "Fine only for public data. Use \"auth != null\" with a "
            "check on $uid for anything private.")


# Payment webhooks (v3 part 3b): a handler that acts on a paid event must check the provider's signature.
PAY_CODE_SUFFIXES = JS_SUFFIXES + PHP_SUFFIXES + PY_SUFFIXES + (".rb", ".go", ".java", ".kt", ".cs")
PAY_TEST_PATH = TESTS_PATH + "|" + NODE_TEST_PATH + "|" + PY_TEST_PATH + "|" + OTHER_TEST_PATH
CONSTANT_TIME_RX = re.compile(r"hash_equals|timingSafeEqual|compare_digest|secure_compare|ConstantTimeCompare"
                              r"|FixedTimeEquals|MessageDigest\.isEqual|safeEqual|constant_time|secureCompare")


def plain_compare_check(m, text, info):
    """Skip a comparison that already sits in a constant-time call, or that only tests for empty."""
    start = text.rfind("\n", 0, m.start()) + 1
    end = text.find("\n", m.end())
    line = text[start:end if end != -1 else len(text)]
    if CONSTANT_TIME_RX.search(line) or re.search(r"typeof\b|\.length\b|\blen\(|strlen\(|\.Length\b|\.size\(\)", line):
        return "skip"
    # A result about the signature (isSignatureVerified === 1, signatureValid == true) is not the signature.
    names = re.findall(r"(?i)\w*(?:signature|callback[_-]?token|webhook[_-]?token)\w*", m.group(0))
    if names and all(re.search(r"(?i)verif|valid|match|result|status|count|name|required|enabled|missing", n)
                     for n in names):
        return "skip"
    return None


# (name, marker of a handler that acts on the event, extra words the file must contain, verification markers)
PAY_PROVIDERS = [
    ("Stripe",
     r"""["'](?:checkout\.session\.(?:completed|async_payment_succeeded)|payment_intent\.succeeded"""
     r"""|invoice\.(?:paid|payment_succeeded)|charge\.succeeded)["']""",
     None,
     r"construct_?[Ee]vent(?!WithoutVerification)|ConstructEvent|[Ss]tripe[-_][Ss]ignature|STRIPE_SIGNATURE"),
    ("PayPal",
     r"""["'](?:PAYMENT\.CAPTURE\.COMPLETED|CHECKOUT\.ORDER\.(?:APPROVED|COMPLETED)|PAYMENT\.SALE\.COMPLETED)["']""",
     None,
     r"verify[-_]webhook[-_]signature|[vV]erifyWebhookSignature|(?i:paypal[-_]transmission[-_]sig)"),
    ("Adyen", r"notificationItems|NotificationRequestItem", r"eventCode",
     r"(?i:hmac_?signature)|HmacValidator|HMACValidator|validateHMAC|isValidHmac|(?i:is_?valid_?hmac)"),
    ("Razorpay", r"""razorpay_payment_id|["'](?:payment\.captured|order\.paid)["']""", r"(?i:razorpay)",
     r"(?i:x-razorpay-signature|razorpay_signature)|[vV]alidateWebhookSignature|[vV]erify_?[Ww]ebhook_?[Ss]ignature"
     r"|[vV]erify_?[Pp]ayment_?[Ss]ignature|validatePaymentVerification|createHmac|hash_hmac|hmac\.new|HMACSHA256"),
    ("Midtrans", r"""["']settlement["']""", r"transaction_status",
     r"signature_key|Midtrans\\Notification|new Notification\(|transaction\.(?:notification|status)\(|Transaction::status\("),
    ("Xendit", r"""["']PAID["']""", r"(?i:xendit)|external_id",
     r"(?i:x-callback-token|callback_?token|webhook_?token|HTTP_X_CALLBACK_TOKEN)"),
]
PAY_PROVIDERS = [(n, re.compile(h), re.compile(w) if w else None, re.compile(v)) for n, h, w, v in PAY_PROVIDERS]
PAY_REQUEST_RX = re.compile(r"req\.(?:body|rawBody|text\(\)|json\(\))|request\.(?:body|data|POST|get_json|json\(\)|text\(\)|form)"
                            r"|\$request->|\$_POST|php://input|params\[|params\.(?:require|permit)|ShouldBind|BindJSON"
                            r"|c\.Bind|@RequestBody|\[FromBody\]|Request\.Body|r\.Body")
PAY_REGISTER_RX = re.compile(r"enabled_events|event_types|eventTypes")


def pay_imports(text, stem):
    """True when the file imports a local file whose name is `stem` (a path in JS, PHP, or Go, a module in Python,
    require_relative in Ruby). A bare package name such as 'stripe' does not count."""
    st = re.escape(stem)
    rxs = [r"(?im)^\s*(?:import|export)\b[^\n]*['\"][^'\"\n]*[/\\]%s(?:\.\w+)?['\"]" % st,
           r"(?im)\brequire\(\s*['\"][^'\"\n]*[/\\]%s(?:\.\w+)?['\"]" % st,
           r"(?im)^\s*use\s+[\w\\]*\\%s\b" % st,
           r"(?m)^\s*(?:from\s+[\w.]*\b%s\b[\w.]*\s+import|import\s+[\w.]*\b%s\b)[^'\"\n]*$" % (st, st),
           r"(?im)^\s*require_relative\s+['\"][^'\"\n]*\b%s['\"]" % st]
    return any(re.search(rx, text) for rx in rxs)


def check_payments(files, rep):
    """A payment webhook handler (it reads the request and acts on a paid event) with no signature check in the
    file. High when the project has no check for that provider at all, Low when another file has one."""
    code = [(rel, text) for rel, text in files
            if rel.lower().endswith(PAY_CODE_SUFFIXES) and not re.search(PAY_TEST_PATH, rel)
            and not rel.lower().endswith(".d.ts")]
    for name, handler_rx, word_rx, verify_rx in PAY_PROVIDERS:
        # A check in another file counts only when that file also names the provider (a generic HMAC helper
        # for some other service does not protect this handler).
        verifiers = [rel for rel, text in code if verify_rx.search(text) and name.lower() in text.lower()]
        for rel, text in code:
            m = handler_rx.search(text)
            if not m or (word_rx and not word_rx.search(text)) or verify_rx.search(text):
                continue
            if not PAY_REQUEST_RX.search(text) or PAY_REGISTER_RX.search(text):
                continue
            n = line_of(text, m.start())
            snip = snippet(text.splitlines(), n)
            if any(pay_imports(text, Path(v).stem) for v in verifiers):
                continue
            if verifiers:
                rep.add("low", "pay.webhook-check-elsewhere",
                        "%s webhook handler without a signature check in this file" % name, rel, n, snip,
                        "The check lives in %s. Make sure this route runs it before trusting the event, or move the "
                        "handler next to it. See references/payments-webhooks.md." % verifiers[0])
            else:
                rep.add("high", "pay.webhook-unverified",
                        "%s webhook handler with no signature check" % name, rel, n, snip,
                        "Anyone can post a fake 'paid' event to this URL. Verify the provider's signature on the raw "
                        "body (or the token) before reading the event, and confirm the amount and order. See "
                        "references/payments-webhooks.md.")


SQL_RAW = (r"(?:DB::(?:raw|statement|select|selectOne|insert|update|delete|unprepared)"
           r"|(?:->|::)(?:whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|selectRaw|groupByRaw|fromRaw))")

RULES = [
    # PHP and Laravel
    Rule("php.raw-blade", "medium", "Unescaped Blade output {!! !!}", r"\{!!(.*?)!!\}",
         "Use {{ }} for text. If HTML is truly needed, clean it first with HTML Purifier (mews/purifier).",
         suffixes=BLADE_SUFFIXES, check=blade_check,
         exclude=r"\{!!\s*(?:csrf_field|method_field|__\(|trans\(|trans_choice\(|\$slot\b|\$attributes\b|config\(|asset\(|url\(|route\(|json_encode\(|Js::from|nl2br\(\s*e\(|clean\(|Purifier::clean\()"),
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
         suffixes=PHP_SUFFIXES, check=unserialize_check, skip_path=TESTS_PATH),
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
         # preventRequestForgery is the Laravel 13 name; validateCsrfTokens is Laravel 11 and 12.
         r"(?:validateCsrfTokens|preventRequestForgery)\(\s*except|protected\s+\$except\s*=",
         "Only routes that verify requests another way (signed webhooks) should be exempt.",
         suffixes=PHP_SUFFIXES),
    Rule("php.public-disk", "low", "File stored on the public disk",
         r"Storage::disk\(\s*['\"]public['\"]\s*\)|->storePublicly(?:As)?\(",
         "Keep receipts, IDs, and personal files on the private local disk and serve them through an authorizing controller.",
         suffixes=PHP_SUFFIXES, skip_path=TESTS_PATH),
    Rule("php.weak-random", "medium", "Predictable random value used for a secret",
         r"(?:\b(?:rand|mt_rand|uniqid|str_shuffle|lcg_value)\s*\(.*(?:token|otp|pin|code|password|secret|reset))"
         r"|(?:(?:token|otp|pin|code|password|secret|reset).*\b(?:rand|mt_rand|uniqid|str_shuffle|lcg_value)\s*\()",
         "Use random_int(), random_bytes(), or Str::random() for tokens, OTPs, and PINs.",
         suffixes=PHP_SUFFIXES, flags=re.I,
         # The keyword can come from a strong generator on the same line (uniqid() . wp_generate_password()).
         exclude=r"wp_generate_password|random_bytes|random_int|Str::random|openssl_random_pseudo_bytes"),
    Rule("php.debug-config", "high", "Debug mode hard-coded on", r"['\"]debug['\"]\s*=>\s*true",
         "Use 'debug' => (bool) env('APP_DEBUG', false).", suffixes=PHP_SUFFIXES, path=r"(^|/)config/app\.php$"),
    Rule("php.session-insecure", "medium", "Session cookie Secure flag hard-coded off",
         r"['\"]secure['\"]\s*=>\s*false", "Use 'secure' => env('SESSION_SECURE_COOKIE') and set it to true in production.",
         suffixes=PHP_SUFFIXES, path=r"(^|/)config/session\.php$"),
    Rule("php.echo-request", "high", "Request data printed without escaping",
         REQUEST_VAR + r"\s*\[",
         "Escape it where it is printed: esc_html() for text, esc_attr() for attributes, esc_url() for links "
         "(htmlspecialchars() outside WordPress). Better still, validate it first.",
         suffixes=PHP_SUFFIXES, check=echo_request_check, skip_path=TESTS_PATH),
    Rule("php.unserialize-request", "high", "Request data passed to unserialize()",
         r"(?<![\w>:$])(?:maybe_)?unserialize\s*\(\s*(?:(?:" + "|".join(sorted(PHP_PASS_THROUGH)) + r")\s*\(\s*)*" + REQUEST_VAR,
         "Never unserialize anything a visitor sends: it can build objects that run code (PHP object injection). "
         "Use json_decode() instead.", suffixes=PHP_SUFFIXES),
    Rule("php.extract-request", "high", "extract() on request data",
         r"(?<![\w>:$])extract\s*\(\s*" + REQUEST_VAR,
         "extract() turns every field a visitor sends into a variable, so they can overwrite yours (including "
         "permission flags). Read the fields you need one by one.", suffixes=PHP_SUFFIXES),
    Rule("wp.sql-interp", "high", "SQL built from a string with a variable ($wpdb)",
         r"\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col|prepare)\s*\(",
         "Use $wpdb->prepare() with placeholders, unquoted: %d for numbers, %s for strings, %i for table and column "
         "names (6.2+). Wrap LIKE values in $wpdb->esc_like() and pass the whole '%...%' string as the argument.",
         suffixes=PHP_SUFFIXES, check=wp_sql_check, skip_path=TESTS_PATH),
    Rule("wp.rest-no-permission", "high", "REST route without a permission_callback",
         r"\bregister_rest_route\s*\(",
         "Add 'permission_callback' => fn() => current_user_can('the_capability'). Without one the route is open to "
         "anyone; WordPress only logs a _doing_it_wrong notice (since 5.5). Use '__return_true' only for public, "
         "read-only routes.", suffixes=PHP_SUFFIXES, check=wp_rest_check, skip_path=TESTS_PATH),
    Rule("wp.ajax-unchecked", "medium", "Action changes data with no nonce or capability check",
         r"""\badd_action\s*\(\s*['"]((?:wp_ajax|admin_post)_(?:nopriv_)?)[\w-]+['"]""",
         "At the top of the handler: check_ajax_referer('my_action') (check_admin_referer for admin-post forms), then "
         "current_user_can('the_capability'). Nonces stop CSRF but are not a permission check.",
         suffixes=PHP_SUFFIXES, check=wp_hook_check, skip_path=TESTS_PATH),
    Rule("wp.is-admin-auth", "medium", "is_admin() used as a permission check", IS_ADMIN_DENY_RX.pattern,
         "is_admin() only says an admin screen or admin-ajax.php is loading, not who the user is; it is true for "
         "every AJAX request. Use current_user_can('manage_options') or the capability the action needs.",
         suffixes=PHP_SUFFIXES),
    Rule("wp.open-redirect", "medium", "Redirect to a URL from the request (wp_redirect)",
         r"\bwp_redirect\s*\(\s*(?:(?:wp_unslash|esc_url_raw|esc_url|sanitize_text_field|sanitize_url|urldecode|trim)\s*\(\s*)*"
         r"(?:" + REQUEST_VAR + r"|\$_SERVER\s*\[\s*['\"]HTTP_REFERER)",
         "Use wp_safe_redirect(), which only allows your own host (add others with the allowed_redirect_hosts filter), "
         "and call exit; after it.", suffixes=PHP_SUFFIXES),
    Rule("wp.login-from-request", "high", "Logs a user in by an ID from the request",
         r"\b(?:wp_set_current_user|wp_set_auth_cookie)\s*\(\s*(?:(?:absint|intval|sanitize_\w+|wp_unslash)\s*\(\s*"
         r"|\(\s*int\s*\)\s*)*" + REQUEST_VAR,
         "Anyone can send any user ID, including the admin's. Log users in only after checking their password or a "
         "single-use, expiring token tied to that user.", suffixes=PHP_SUFFIXES),
    Rule("wp.raw-upload", "medium", "File upload saved without a type check",
         r"(?<![\w>:$])move_uploaded_file\s*\(",
         "Use wp_handle_upload() with a 'mimes' list of the types you accept (it checks the real file type with "
         "wp_check_filetype_and_ext()), and never allow .php or .phtml.",
         suffixes=PHP_SUFFIXES, check=raw_upload_check, skip_path=TESTS_PATH),
    # Rails
    Rule("rails.sql-interp", "high", "SQL built with #{} interpolation (Rails)",
         r"""(?:\.(?:where|find_by_sql|order|reorder|select|joins|group|having|pluck|exists\?|update_all|delete_all|count_by_sql|from|lock|not)"""
         r"""|connection\.(?:execute|exec_query|select_all|select_one|select_value|select_values|exec_update|exec_delete))"""
         r"""\s*\(?\s*"[^"\n]*#\{""",
         "Use placeholders: where(\"name = ?\", name) or a hash, where(name: name). For ORDER BY, map the choice to a fixed "
         "column. Wrap LIKE input in sanitize_sql_like.", suffixes=(".rb",), skip_path=OTHER_TEST_PATH),
    Rule("rails.permit-all", "high", "params.permit! allows every attribute",
         r"\bparams\.permit!",
         "Rails' guide: it allows \"all current and future model attributes\" to be mass-assigned. Use "
         "params.expect(order: [:quantity, :note]) or require(...).permit(...) with the fields users may set.",
         suffixes=(".rb",)),
    Rule("rails.html-safe", "medium", "Output marked safe skips Rails' HTML escaping",
         r"\.html_safe\b(?!\?)|<%=[ \t]*raw\b(?![ \t]*\(?[ \t]*t\()|<%==|(?<![\w.:@])raw[ \t]*\((?![ \t]*(?:[\"']|t\())"
         r"|(?<![\w.:@])raw[ \t]+(?:@|params\b)",
         "Leave escaping on (<%= %>). If HTML is needed, clean it with sanitize(html) or build it with content_tag and "
         "tag helpers.", suffixes=RB_SUFFIXES, check=rails_safe_check, skip_path=OTHER_TEST_PATH + r"|\.text\.erb$"),
    Rule("rails.csrf-off", "low", "CSRF protection skipped",
         r"\bskip_forgery_protection\b|skip_before_action\s+:verify_authenticity_token",
         "Only for controllers that never use cookie sessions (token APIs) or that verify a signature (webhooks).",
         suffixes=(".rb",)),
    Rule("rails.open-redirect", "medium", "Redirect to a URL from the request, with allow_other_host",
         r"redirect_to\b[^\n]*(?:params|request\.referr?er)[^\n]*allow_other_host:\s*true"
         r"|redirect_to\b[^\n]*allow_other_host:\s*true[^\n]*params",
         "allow_other_host: true turns off Rails' open redirect check (on since 7.0 defaults). Redirect to a path, or "
         "check the host against an allowlist first.", suffixes=(".rb",)),
    Rule("rails.shell-interp", "high", "Shell command built with #{} interpolation",
         r"""(?:(?<![\w.])(?:system|exec|spawn)|IO\.popen|Open3\.\w+|Kernel\.(?:system|exec|spawn))\s*\(?\s*"[^"\n]*#\{"""
         r"""|`[^`\n]*#\{|%x[({\[][^\n]*#\{""",
         "Pass arguments separately: system(\"convert\", path, \"out.png\"). Never put input into a shell string.",
         suffixes=(".rb",), skip_path=OTHER_TEST_PATH, check=rails_shell_check),
    Rule("rails.unsafe-deserialize", "high", "Marshal or unsafe YAML load",
         r"\bMarshal\.load\s*\(|\b(?:YAML|Psych)\.unsafe_load\b",
         "Ruby's docs: \"never unmarshal user supplied input or other untrusted data\"; it can lead to remote code "
         "execution. Use JSON, or YAML.safe_load.", suffixes=(".rb",), skip_path=OTHER_TEST_PATH),
    Rule("rails.constantize-params", "high", "Class name taken from the request",
         r"params\[[^\]]+\]\.(?:safe_)?constantize|params\.(?:fetch|dig)\([^)]*\)\.(?:safe_)?constantize",
         "Map the allowed values to classes in a hash; never turn request input into a class.", suffixes=(".rb",)),
    Rule("rails.send-file-user-path", "medium", "File path taken from the request (send_file)",
         r"send_(?:file|data)\b[^\n]*params\[",
         "Look the file up by an ID you check (Active Storage, or a record the user owns); never build the path from "
         "input.", suffixes=(".rb",), check=rails_send_file_check),
    Rule("rails.force-ssl-off", "medium", "force_ssl turned off in production",
         r"config\.force_ssl\s*=\s*false",
         "Set config.force_ssl = true (and config.assume_ssl = true behind a proxy that ends TLS).",
         suffixes=(".rb",), path=r"(^|/)config/environments/production\.rb$"),
    # Spring (Java, Kotlin)
    Rule("spring.sql-concat", "high", "SQL built from a string with a variable (Java/Kotlin)",
         r"""(?:createNativeQuery|createQuery|\.query(?:ForObject|ForList|ForMap|ForRowSet|ForStream)?|\.update|\.execute"""
         r"""|executeQuery|executeUpdate|prepareStatement|batchUpdate)\s*\(\s*"(?i:[^"\n]*\b(?:select|insert|update|delete"""
         r"""|where|from|order\s+by)\b)[^"\n]*(?:"\s*\+\s*[A-Za-z_(]|\$\{?[A-Za-z_])""",
         "Bind parameters: jdbcTemplate.query(\"... where id = ?\", mapper, id), or :name parameters in JPA queries. Map "
         "sort columns through an allowlist.", suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("spring.csrf-disabled", "low", "Spring Security CSRF protection turned off",
         r"csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\(\))|\.csrf\(\)\s*\.disable\(\)"
         r"|csrf\s*\{\s*disable\(\)\s*\}",
         "Spring's docs: disabling is for services \"used only by non-browser clients\". Keep it on for anything a "
         "browser logs into with a cookie (basic auth included).", suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("spring.permit-all", "medium", "Every remaining request is allowed without login",
         r"anyRequest\(\)\s*\.permitAll\(\)|authorize\(\s*anyRequest\s*,\s*permitAll\s*\)",
         "End the rules with anyRequest().authenticated() and open single paths with requestMatchers(...).permitAll().",
         suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("spring.actuator-all", "medium", "Every Actuator endpoint exposed over HTTP",
         r"management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?\*|exposure:\s*\r?\n\s+include:\s*[\"']?\*",
         "By default only health is exposed. List what you need (health,info), keep env, heapdump, and loggers off "
         "the public port (management.server.port), and secure the rest with Spring Security.",
         suffixes=SPRING_CONF, skip_path=SPRING_DEV_PATH),
    Rule("spring.error-stacktrace", "medium", "Error pages include the stack trace",
         r"include-stacktrace\s*[=:]\s*[\"']?always",
         "Leave spring.web.error.include-stacktrace at its default (never). Spring Boot 4 renamed server.error.* to "
         "spring.web.error.*.", suffixes=SPRING_CONF, skip_path=SPRING_DEV_PATH),
    Rule("spring.h2-console", "medium", "H2 database console turned on",
         r"h2\.console\.enabled\s*[=:]\s*true",
         "The H2 console is for development only (it is off by default). Turn it off outside a dev profile.",
         suffixes=SPRING_CONF, skip_path=SPRING_DEV_PATH),
    Rule("spring.noop-password", "high", "Passwords stored in plain text (NoOpPasswordEncoder)",
         r"\bNoOpPasswordEncoder\b",
         "Use PasswordEncoderFactories.createDelegatingPasswordEncoder() (bcrypt by default) or Argon2PasswordEncoder.",
         suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("java.tls-off", "high", "TLS certificate or host name checks turned off",
         r"\bNoopHostnameVerifier\b|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true"
         r"|checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}",
         "Remove it and fix the certificate or trust store instead.", suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("java.unsafe-deserialize", "medium", "Deserialization that can build any class",
         r"\b(?:activate|enable)DefaultTyping\s*\(|new\s+ObjectInputStream\s*\(",
         "Never deserialize untrusted bytes with ObjectInputStream, and don't turn on Jackson default typing. Use plain "
         "JSON into fixed DTO classes.", suffixes=JVM_SUFFIXES, skip_path=OTHER_TEST_PATH),
    # ASP.NET Core
    Rule("dotnet.sql-raw", "high", "SQL built from an interpolated or joined string (.NET)",
         r"""(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw)\s*(?:<[^>]*>)?\s*\(\s*(?:\$@?"|@\$"|"[^"\n]*"\s*\+)"""
         r"""|new\s+(?:Sql|Npgsql|MySql|Sqlite|Oracle)Command\s*\(\s*(?:\$@?"|@\$"|"[^"\n]*"\s*\+)"""
         r"""|CommandText\s*=\s*(?:\$@?"|@\$"|"[^"\n]*"\s*\+)"""
         r"""|\.(?:Query|QueryAsync|Execute|ExecuteAsync|QueryFirst\w*|QuerySingle\w*)\s*(?:<[^>]*>)?\s*\(\s*(?:\$@?"|@\$")"""
         r"""(?=[^"\n]*\b(?i:select|insert|update|delete)\b)""",
         "Use FromSql($\"... {id}\") or FromSqlInterpolated, which send values as parameters, or SqlParameter and "
         "Dapper parameters. EF Core's docs: FromSqlRaw \"can be vulnerable to SQL injection attacks\".",
         suffixes=(".cs",), skip_path=OTHER_TEST_PATH),
    Rule("dotnet.html-raw", "medium", "Output that skips Razor's HTML encoding",
         r"Html\.Raw\s*\(|new\s+HtmlString\s*\(|\(MarkupString\)",
         "Razor encodes output by default; keep it. If HTML is needed, clean it with an HTML sanitizer first.",
         suffixes=CS_SUFFIXES, check=literal_only_check, skip_path=OTHER_TEST_PATH),
    Rule("dotnet.antiforgery-off", "low", "Antiforgery (CSRF) check turned off",
         r"\[IgnoreAntiforgeryToken\]|\.DisableAntiforgery\s*\(",
         "Only for endpoints that never use cookie authentication or that verify a signature (webhooks).",
         suffixes=CS_SUFFIXES),
    Rule("dotnet.dev-exception", "medium", "Developer exception page turned on outside Development",
         r"\bUseDeveloperExceptionPage\s*\(",
         "Microsoft: \"Don't enable the Developer Exception Page unless the app is running in the Development "
         "environment.\" WebApplication turns it on in Development by itself; use UseExceptionHandler elsewhere.",
         suffixes=(".cs",), check=dev_exception_check, skip_path=OTHER_TEST_PATH),
    Rule("dotnet.tls-off", "high", "TLS certificate checks turned off (.NET)",
         r"(?:ServerCertificateCustomValidationCallback|RemoteCertificateValidationCallback|ServerCertificateValidationCallback)"
         r"\s*\+?=\s*(?:\([^)]*\)|\w+)\s*=>\s*true|DangerousAcceptAnyServerCertificateValidator",
         "Remove it and fix the certificate or trust store instead; otherwise anyone on the network can read the traffic.",
         suffixes=(".cs",), skip_path=OTHER_TEST_PATH),
    Rule("dotnet.unsafe-deserialize", "high", "Deserializer that lets the data choose the type",
         r"\bBinaryFormatter\b|\bSoapFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b"
         r"|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)",
         "Use System.Text.Json into fixed types. BinaryFormatter was removed in .NET 9, and Json.NET says TypeNameHandling "
         "\"should be used with caution\" with outside JSON.", suffixes=(".cs",), skip_path=OTHER_TEST_PATH),
    Rule("dotnet.secret-in-appsettings", "high", "Password or secret written in appsettings",
         r"""(?i)\b(?:password|pwd)\s*=\s*(?![;"'{$<*]|\s)[^;"'\s]{3,}"""
         r"""|"(?:ClientSecret|ApiKey|SecretKey|Secret|Password|SigningKey)"\s*:\s*"(?!\s*"|<|\{|\$\{|(?i:change|replace|your|xxx|todo))[^"]{6,}\"""",
         "Microsoft: \"Never store secrets in a configuration file such as appsettings.json\". Use the Secret Manager in "
         "development and environment variables or a key vault in production, then change this secret.",
         suffixes=(".json",), path=r"(^|/)appsettings(?!\.Development)[\w.]*\.json$"),
    # Go
    Rule("go.sql-interp", "high", "SQL built with fmt.Sprintf or + (Go)",
         r"""\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Prepare|PrepareContext|Raw|Where|Order|Having"""
         r"""|Joins|Group|Queryx|QueryRowx|MustExec|NamedExec)\s*\(\s*(?:[\w&.]+\s*,\s*)?(?:fmt\.Sprintf\s*\(|"[^"\n]*"\s*\+\s*\w)"""
         r"""|\.(?:Select|Get)\s*\(\s*(?:[\w&.]+\s*,\s*)?(?:fmt\.Sprintf\s*\(\s*"(?i:[^"\n]*\bselect\b)"""
         r"""|"(?i:[^"\n]*\bselect\b)[^"\n]*"\s*\+\s*\w)""",
         "Use placeholders: db.QueryContext(ctx, \"... WHERE id = $1\", id) (? for MySQL), or GORM's Where(\"name = ?\", "
         "name). Map sort columns through an allowlist.", suffixes=GO_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("go.text-template", "medium", "text/template used for web pages (no HTML escaping)",
         r'"text/template"',
         "Use html/template, which escapes by context (HTML, JavaScript, CSS, URLs). Go's docs: it \"should be used "
         "instead of text/template whenever the output is HTML\".", suffixes=GO_SUFFIXES, check=go_template_check,
         skip_path=OTHER_TEST_PATH),
    Rule("go.template-unescaped", "medium", "Value marked safe skips html/template escaping",
         r"\btemplate\.(?:HTML|JS|JSStr|URL|HTMLAttr|CSS|Srcset)\s*\(\s*(?![\"`])",
         "Go's docs: \"Use of this type presents a security risk\". Pass plain strings and let the template escape them, "
         "or sanitize HTML first (bluemonday).", suffixes=GO_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("go.exec-shell", "high", "Shell command built from a string (Go)",
         r"""exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell)"\s*,\s*"(?:-c|/c|/C|-Command)\"""",
         "Run the program directly with separate arguments: exec.CommandContext(ctx, \"convert\", path, \"out.png\").",
         suffixes=GO_SUFFIXES, check=go_shell_check, skip_path=OTHER_TEST_PATH),
    Rule("go.tls-off", "high", "TLS certificate checks turned off (InsecureSkipVerify)",
         r"\bInsecureSkipVerify\s*:\s*true",
         "Go's docs: in this mode \"TLS is susceptible to machine-in-the-middle attacks\". Remove it, and add the right CA "
         "to RootCAs instead.", suffixes=GO_SUFFIXES, skip_path=OTHER_TEST_PATH),
    Rule("go.weak-random", "medium", "math/rand used for a secret",
         r"\brand\.(?:Intn|Int|Int31n|Int63n|IntN|Int64N|Uint32|Uint64|Read|Perm)\s*\(",
         "Go's docs: math/rand \"should not be used for security-sensitive work\". Use crypto/rand (rand.Text() for "
         "tokens, Go 1.24+).", suffixes=GO_SUFFIXES, check=go_rand_check, skip_path=OTHER_TEST_PATH,
         require=r"(?i:token|secret|passw|otp|nonce|salt|session|reset|api_?key|code)"),
    Rule("go.no-timeouts", "low", "HTTP server without timeouts",
         r"\bhttp\.ListenAndServe(?:TLS)?\s*\(|http\.Server\s*\{",
         "http.ListenAndServe uses a Server with no timeouts, so slow clients can hold connections open. Use "
         "&http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: ..., WriteTimeout: ..., IdleTimeout: ...}.",
         suffixes=GO_SUFFIXES, check=go_server_check, skip_path=OTHER_TEST_PATH),
    Rule("go.path-user-input", "medium", "File path built from the request (Go)",
         r"(?:filepath\.Join|path\.Join|http\.ServeFile|os\.(?:Open|ReadFile|Create))\s*\([^)\n]*(?:\.FormValue\(|\.URL\.Query\(\)"
         r"|\.PathValue\(|\.Param\(|\.Query\(|chi\.URLParam\(|mux\.Vars\()",
         "Open files through os.Root (Go 1.24+), which refuses paths outside the folder, or check filepath.IsLocal(name) "
         "first.", suffixes=GO_SUFFIXES, skip_path=OTHER_TEST_PATH),
    # Firebase rules
    Rule("firebase.rules-open", "high", "Firebase rules let anyone write",
         r"\ballow\s+((?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*)"
         r"\s*(?::\s*if\s+true\s*)?;",
         "Firebase: open access means \"anyone who guesses your project ID can steal, modify, or delete the data.\" "
         "Require request.auth and check ownership, such as request.auth.uid == userId.",
         suffixes=(".rules",), check=firebase_rules_check),
    Rule("firebase.rules-test-mode", "high", "Firebase starter (test mode) rules still in place",
         r"request\.time\s*<\s*timestamp\.date\s*\(",
         "These starter rules let anyone read, change, and delete all data until the date, then block every client. "
         "Write real rules before launch and test them with the emulator.", suffixes=(".rules",)),
    Rule("firebase.rules-any-user", "medium", "Any signed-in user can reach every document or file",
         r"\ballow\s+[\w\s,]*\b(?:read|write|get|list|create|update|delete)\b[\w\s,]*:\s*if\s+request\.auth\s*!=\s*null\s*;",
         "Anyone can sign up, so this is close to public. Firebase lists it as insecure. Limit each path to its owner "
         "(request.auth.uid == userId) or a role in a custom claim.", suffixes=(".rules",), check=firebase_any_user_check),
    Rule("firebase.rtdb-open", "high", "Realtime Database rules let anyone write",
         r"""["']\.(read|write)["']\s*:\s*(?:true|["']true["'])""",
         "Use \"auth != null\" with a check on $uid, such as \".write\": \"$uid === auth.uid\".",
         suffixes=(".json",), path=r"(^|/)(?:database[\w.-]*\.rules|[\w.-]*rules)\.json$", check=rtdb_check),
    Rule("html.alpine-x-html", "medium", "Alpine x-html renders raw HTML", r"\bx-html\s*=",
         "Use x-text, or sanitize with DOMPurify before using x-html.",
         suffixes=(".php", ".html", ".htm", ".js", ".ts", ".vue"), check=xhtml_check),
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
    # Node: Express and NestJS (references/stack-node.md)
    Rule("node.sql-interp", "high", "SQL built from a string with a variable",
         r"\$(?:query|execute)RawUnsafe\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"
         r"|\.(?:query|raw|execute|whereRaw|where|andWhere|orWhere|having|orderBy)\s*\(\s*"
         r"(?:`[^`]*\$\{|['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|ORDER BY)\b[^'\"]*['\"]\s*\+)",
         "Pass values as parameters: db.query('... WHERE id = $1', [id]), Prisma $queryRaw`... ${id}` (tagged, not Unsafe), "
         "knex.raw('?', [id]). Map column and sort names through an allowlist.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.mass-assign", "high", "Mass assignment from the whole request body",
         r"(?:\b(?:create|update|insert|insertMany|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate|upsert|build|bulkCreate)"
         r"\s*\((?:[^()]*?,\s*)?|\bdata\s*:\s*|Object\.assign\s*\(\s*[\w.]+\s*,\s*)req\.body\b(?!\s*\.)",
         "Validate the body with a schema (zod) and copy only the fields users may set: { name, email } = parsed.data.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.exec-interp", "high", "Shell command built from a string with a variable",
         r"(?:(?<![\w.$])|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)",
         "Use execFile or spawn with an argument array and no shell: execFile('convert', [input, output]).",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.session-secret-literal", "high", "Session secret written in the code",
         r"\b(?:session|expressSession)\s*\(\s*\{[^}]*?\bsecret\s*:\s*\[?\s*['\"][^'\"]+['\"]",
         "Read it from an environment variable (secret: process.env.SESSION_SECRET), rotate it, and use a long random value. "
         "An array of secrets allows rotation.", suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=session_check),
    Rule("node.trust-proxy-all", "medium", "Every proxy is trusted (trust proxy true)",
         r"\.set\s*\(\s*['\"]trust proxy['\"]\s*,\s*true\s*\)|\btrustProxy\s*:\s*true\b",
         "Trust only your own proxy: the hop count (app.set('trust proxy', 1)) or its address. With true, a client can set "
         "X-Forwarded-For and get a new IP for every request, which skips IP rate limits.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.send-file-user-path", "medium", "File path built from the request (path traversal)",
         r"\b(?:res\.(?:sendFile|download)|createReadStream|readFile|readFileSync)\s*\((?=[^;\n]*\breq\.(?:params|query|body)\b)",
         "Map the request value to an allowlist of file names, or use res.sendFile(name, { root: dir }) after checking the name.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=send_file_check),
    Rule("node.open-redirect", "medium", "Redirect to an address from the request (open redirect)",
         r"\bres\.(?:redirect|location)\s*\(\s*(?:\d{3}\s*,\s*)?req\.(?:query|body|params)\b",
         "Redirect only to relative paths or an allowlist of destinations. Express does not check the address.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.error-stack", "medium", "Error stack sent to the client",
         r"\bstack\s*:\s*(?:err|error|e|ex)\.stack\b|\.(?:send|json|end)\s*\(\s*(?:err|error|e|ex)\.stack\b",
         "Send a generic message and an error ID, and log the stack on the server. Also set NODE_ENV=production, "
         "or Express's default error handler sends the stack.", suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH,
         check=error_stack_check),
    Rule("node.nosql-where", "medium", "MongoDB $where runs JavaScript on the database",
         r"""['"]?\$where['"]?\s*:|\.\$where\s*\(""",
         "Use normal query operators instead of $where, and validate that inputs are strings so { $gt: '' } can't slip in.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("nest.validation-no-whitelist", "medium", "ValidationPipe keeps properties the DTO doesn't declare",
         r"\bnew\s+ValidationPipe\s*\(",
         "Use new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }), or extra fields like role or isAdmin "
         "reach your handlers.", suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=validation_pipe_check),
    Rule("nest.fastify-trust-proxy-number", "low", "Fastify trustProxy set to a hop count",
         r"\bFastifyAdapter\s*\(\s*\{[^}]*\btrustProxy\s*:\s*\d+",
         "On Fastify 5.12.1 and later (installed by @nestjs/platform-fastify 12), a number trusts no proxy, so every client "
         "shares the proxy's IP in rate limits. Pass the proxy's address or range instead.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH),
    Rule("node.session-memory-store", "low", "express-session uses the default MemoryStore",
         r"\b(?:session|expressSession)\s*\(\s*\{",
         "MemoryStore is not built for production: it leaks memory and forgets every session on restart. "
         "Use a real store (Redis, Postgres).", suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=session_store_check),
    Rule("node.jwt-verify-no-alg", "low", "jwt.verify() without an algorithms list",
         r"\bjwt\.verify\s*\(",
         "Pin the algorithm: jwt.verify(token, key, { algorithms: ['HS256'] }), so a token can't pick its own.",
         suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=jwt_verify_check),
    Rule("node.multer-no-limits", "low", "multer without upload limits",
         r"\bmulter\s*\(",
         "Set limits (fileSize, files, fields): multer has no file size or count limit by default. Add multer only to "
         "the routes that take uploads, never app.use().", suffixes=JS_SUFFIXES, skip_path=NODE_TEST_PATH, check=multer_check),
    # Python: Django, FastAPI, Flask (references/stack-python.md)
    Rule("py.sql-interp", "high", "SQL built from a string with a variable",
         r"(?:\.(?:execute|executemany|executescript|raw|extra)|(?<![\w.])(?:text|RawSQL))\s*\(",
         "Pass values as parameters: cursor.execute('... WHERE id = %s', [id]), Model.objects.raw('... = %s', [x]), "
         "text('... = :id') with {'id': id}. Never an f-string, %, .format(), or +. Map column names through an allowlist.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_sql_check),
    Rule("py.shell-interp", "high", "Shell command built from a string with a variable",
         r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(",
         "Pass an argument list without a shell: subprocess.run(['convert', path, 'out.png'], check=True).",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_shell_check),
    Rule("py.eval", "high", "eval() or exec() runs a string as code", r"(?<![\w.])(?:eval|exec)\s*\(",
         "Remove it. For data use json.loads() or ast.literal_eval().", suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.mass-assign", "high", "Model fields set from the whole request",
         r"\*\*\s*(?:await\s+)?request\.(?:POST|GET|data|json|form|args|values|get_json\s*\()",
         "Validate with a form, serializer, or Pydantic model that lists the allowed fields, then pass only those.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.secret-key-literal", "high", "Secret key written in the code",
         r"""\bsecret_key\s*=\s*["'][^"'\n]+["']|\[\s*["']SECRET_KEY["']\s*\]\s*=\s*["'][^"'\n]+["']""",
         "Read it from the environment (os.environ['SECRET_KEY']) and rotate it. Django's startproject key starts with "
         "django-insecure-: replace it before going live. Django supports SECRET_KEY_FALLBACKS for rotation.",
         suffixes=PY_SUFFIXES, flags=re.I, skip_path=PY_DEV_PATH + "|" + PY_TEST_PATH),
    Rule("py.tls-off", "high", "TLS certificate verification turned off",
         r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\s*\(|\bverify_mode\s*=\s*ssl\.CERT_NONE",
         "Remove verify=False. It makes the connection open to man-in-the-middle attacks. Point verify at a CA bundle "
         "if the server uses a private certificate.", suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.jwt-unverified", "high", "JWT accepted without checking its signature",
         r"""["']verify_signature["']\s*:\s*False|\balgorithms\s*=\s*\[[^\]]*["']none["']""",
         "Verify every token: jwt.decode(token, key, algorithms=['HS256']).", suffixes=PY_SUFFIXES, flags=re.I,
         skip_path=PY_TEST_PATH),
    Rule("py.weak-hash", "high", "Password hashed with MD5 or SHA-1", r"\bhashlib\.(?:md5|sha1)\s*\(",
         "Use the framework's hasher (Django's make_password, pwdlib with Argon2 in FastAPI, werkzeug.security in Flask).",
         suffixes=PY_SUFFIXES, require=r"(?i:passw)", skip_path=PY_TEST_PATH),
    Rule("py.debug-on", "medium", "Debug mode switched on in code",
         r"^\s*DEBUG\s*=\s*True\b|\.run\s*\([^)\n]*\bdebug\s*=\s*True|\bapp\.debug\s*=\s*True|\[\s*[\"']DEBUG[\"']\s*\]\s*=\s*True",
         "Read it from the environment and keep it off in production. Django's debug page leaks source code, settings, "
         "and local variables; Flask's debugger runs any code from the browser.",
         suffixes=PY_SUFFIXES, flags=re.M, skip_path=PY_DEV_PATH + "|" + PY_TEST_PATH, check=py_debug_check),
    Rule("py.allowed-hosts-any", "medium", "ALLOWED_HOSTS accepts any host", r"""\bALLOWED_HOSTS\s*=\s*\[[^\]]*["']\*["']""",
         "List your real domains. With a wildcard you must validate the Host header yourself, or password reset links "
         "and absolute URLs can point to an attacker's host.", suffixes=PY_SUFFIXES, skip_path=PY_DEV_PATH + "|" + PY_TEST_PATH),
    Rule("py.unsafe-deserialize", "medium", "Loading data that can run code (pickle or unsafe YAML)",
         r"\b(?:pickle|cPickle|_pickle|dill|jsonpickle)\.(?:loads?|Unpickler|decode)\s*\(|\bshelve\.open\s*\(|\byaml\.unsafe_load(?:_all)?\s*\("
         r"|\byaml\.load(?:_all)?\s*\([^)\n]*Loader\s*=\s*(?:yaml\.)?C?(?:Unsafe)?Loader\b",
         "Never load pickle from users, uploads, cookies, or caches others can write. Use JSON, and yaml.safe_load() for YAML.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.mark-safe", "medium", "Value marked safe skips HTML escaping",
         r"\b(?:mark_safe|Markup|SafeString)\s*\(",
         "Let the template escape it. To build HTML with values, use format_html() (Django) or Markup.format() (Jinja).",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_mark_safe_check),
    Rule("py.template-safe", "medium", "Template prints a value without escaping",
         r"\{\{[^}]*\|\s*safe\b[^}]*\}\}|\{%-?\s*autoescape\s+(?:off|false)\b",
         "Remove |safe and autoescape off. If HTML is truly needed, clean it first (nh3 or bleach) on the server.",
         suffixes=PY_TEMPLATE_SUFFIXES, skip_path=PY_TEST_PATH, check=py_template_safe_check),
    Rule("py.proxy-trust-all", "medium", "Every proxy is trusted (forwarded allow IPs *)",
         r"""--forwarded-allow-ips(?:\s+|=)["']?\*|\bforwarded_allow_ips\s*=\s*["']\*|FORWARDED_ALLOW_IPS\s*[=:]\s*["']?\*""",
         "Trust only your proxy's address. With *, any client can set X-Forwarded-For and X-Forwarded-Proto, which "
         "skips IP rate limits and fakes HTTPS.", skip_path=PY_TEST_PATH),
    Rule("py.send-file-user-path", "medium", "File path built from the request (path traversal)",
         r"\b(?:send_file|FileResponse|open)\s*\((?=[^\n]*\brequest\.(?:args|form|values|GET|POST|query_params|path_params)\b)",
         "Use send_from_directory(folder, name) in Flask, or map the value to an allowlist of file names.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.open-redirect", "medium", "Redirect to an address from the request (open redirect)",
         r"\b(?:redirect|HttpResponseRedirect|RedirectResponse)\s*\(\s*(?:url\s*=\s*)?request\.(?:args|GET|POST|form|values|query_params)\b",
         "Redirect only to relative paths or an allowlist. Django has url_has_allowed_host_and_scheme() for next= values.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    Rule("py.fields-all", "medium", "Form or serializer accepts every model field", r"""\bfields\s*=\s*["']__all__["']""",
         "List the fields users may edit. Django warns that __all__ can expose fields added later, and let users change "
         "which object is updated.", suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_fields_all_check),
    Rule("py.tarfile-extract", "medium", "Archive extracted without a filter (path traversal)", r"\.extractall\s*\(",
         "Pass filter='data' (the default only from Python 3.14). On 3.13 and older the default trusts every path and link.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_tar_check),
    Rule("py.weak-random", "medium", "random used for a secret", r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\(",
         "Use the secrets module (secrets.token_urlsafe(), secrets.randbelow()). random is not safe for security.",
         suffixes=PY_SUFFIXES, require=r"(?i:token|secret|passw|otp|\bpin\b|salt|nonce|reset|verif|api_?key|session)", skip_path=PY_TEST_PATH),
    Rule("py.jinja-autoescape", "low", "Jinja Environment without autoescape",
         r"\b(?:jinja2\.)?Environment\s*\(",
         "Jinja escapes nothing by default when you create the Environment yourself. Use autoescape=select_autoescape() "
         "for HTML (plain text emails don't need it).", suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH, check=py_jinja_check),
    Rule("py.csrf-exempt", "low", "View exempt from CSRF protection", r"@csrf_exempt\b",
         "Fine for a webhook that checks a signature. Anything a logged-in browser calls needs the CSRF check.",
         suffixes=PY_SUFFIXES, skip_path=PY_TEST_PATH),
    # Headers set in code or server config
    Rule("csp.unsafe-inline", "medium", "CSP allows inline scripts ('unsafe-inline' in script-src)",
         r"script-src\b[^;\n\"`]*'unsafe-inline'",
         "Use a nonce or hashes and drop 'unsafe-inline', or injected scripts still run. For Laravel with Vite see "
         "assets/laravel/SecurityHeaders.php, for Next.js see assets/nextjs/proxy.ts.",
         suffixes=PHP_SUFFIXES + JS_SUFFIXES + (".conf", ".htaccess", ".toml", ".json", ".yml", ".yaml"),
         skip_path=TESTS_PATH, check=csp_check),
    # Payment webhooks
    Rule("pay.stripe-skip-verify", "high", "Stripe event built without checking its signature",
         r"constructEventWithoutVerification\(",
         "Use stripe.webhooks.constructEvent(rawBody, signatureHeader, endpointSecret) for anything that arrives at "
         "your endpoint. Without the check anyone can post a fake event. See references/payments-webhooks.md.",
         suffixes=JS_SUFFIXES, skip_path=PAY_TEST_PATH),
    Rule("pay.signature-plain-compare", "low", "Signature or webhook token compared with == instead of a constant-time check",
         r"(?i)(?:signature|callback[_-]?token|webhook[_-]?token)\w*['\"\])]*[ \t]*[!=]==?[ \t]*"
         r"(?!(?:null|undefined|none|nil|false|true|''|\"\"|\d+)\b)[\w$'\"(]"
         r"|[!=]==?[ \t]*[\w$.\[\]'\"()>-]*(?:signature|callback[_-]?token|webhook[_-]?token)\w*",
         "Compare with a constant-time function (hash_equals, crypto.timingSafeEqual, hmac.compare_digest, "
         "ActiveSupport::SecurityUtils.secure_compare, subtle.ConstantTimeCompare, CryptographicOperations.FixedTimeEquals).",
         suffixes=PAY_CODE_SUFFIXES, skip_path=PAY_TEST_PATH, check=plain_compare_check),
    # Secret-sounding public env variables are a project-level check: see check_public_env().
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


SECURITY_SWITCH_RX = re.compile(r"RATE_?LIMIT|THROTTL|CAPTCHA|TURNSTILE|HONEYPOT|CSRF|TWO_FACTOR|2FA|MFA|CSP|HSTS"
                                r"|FORCE_HTTPS|SECURITY_HEADERS")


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
    for key, value in env.items():
        v = value.strip().strip("'\"").lower()
        off = v in ("false", "off", "no", "disabled") or (v == "0" and re.search(r"_(?:ENABLED?|ON|ACTIVE)$", key))
        if off and SECURITY_SWITCH_RX.search(key):
            n = env_line(text, key)
            if is_prod:
                rep.add("medium", "env.security-switch-off", "Security switch turned off in a production env file: " + key,
                        rel, n, key + "=" + value, "Turn it back on, or remove the line so the safe default applies.")
            else:
                rep.add("info", "env.security-switch-off", "Security switch turned off: " + key + " (fine only on your own machine)",
                        rel, n, key + "=" + value,
                        "Make sure the production env file turns it on, or leaves it out so the safe default applies.")
    public_prefixes = ("NEXT_PUBLIC_", "NUXT_PUBLIC_", "VITE_", "PUBLIC_", "EXPO_PUBLIC_", "REACT_APP_")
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


def walk(root, skip_prefixes=()):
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
                if skip_prefixes and (rel + "/").startswith(skip_prefixes):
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
    info = {"laravel": False, "next": False, "supabase": False, "fortify": False, "purifier": False,
            "composer": None, "package": None}
    composer = read_json(root / "composer.json") if (root / "composer.json").exists() else None
    package = read_json(root / "package.json") if (root / "package.json").exists() else None
    info["composer"], info["package"] = composer, package
    if composer:
        req = {**(composer.get("require") or {}), **(composer.get("require-dev") or {})}
        info["laravel"] = "laravel/framework" in req or (root / "artisan").exists()
        info["fortify"] = "laravel/fortify" in req
        # HTML Purifier counts only when app code really calls clean(), not just when it is installed.
        if "mews/purifier" in req and (root / "app").is_dir():
            info["purifier"] = any(re.search(r"(?<![\w>$])clean\(|Purifier::clean\(", read_text(p) or "")
                                   for p in (root / "app").rglob("*.php"))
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
        info["js_deps"] = deps
        lock = read_json(root / "package-lock.json") if (root / "package-lock.json").exists() else None

        def ver(name):
            if lock and isinstance(lock.get("packages"), dict):
                v = lock["packages"].get("node_modules/" + name, {}).get("version")
                if v:
                    info[name + "_from_lock"] = True
                    return v
            return deps.get(name, "?")

        if "next" in deps:
            info["next"] = True
            info["next_version"] = ver("next")
            rep.stack.append("Next.js " + ver("next"))
        if "react" in deps:
            rep.stack.append("React " + ver("react"))
        if "@supabase/supabase-js" in deps or "@supabase/ssr" in deps:
            info["supabase"] = True
            rep.stack.append("Supabase JS " + ver("@supabase/supabase-js"))
        if "express" in deps:
            info["express"] = True
            rep.stack.append("Express " + ver("express"))
        if "@nestjs/core" in deps:
            info["nest"] = True
            rep.stack.append("NestJS " + ver("@nestjs/core"))
        if not info["next"] and not deps.get("react") and deps and not (info.get("express") or info.get("nest")):
            rep.stack.append("Node project")
    detect_python(root, info, rep)
    detect_wordpress(root, info, rep)
    detect_more(root, info, rep)
    if (root / "supabase").is_dir():
        info["supabase"] = True
        if not any(s.startswith("Supabase") for s in rep.stack):
            rep.stack.append("Supabase")
    return info


WP_CORE_SKIP_PREFIXES = ("wp-admin/", "wp-includes/", "wp-content/uploads/", "wp-content/cache/",
                         "wp-content/upgrade/")


def detect_wordpress(root, info, rep):
    """A WordPress site (wp-config.php, wp-content/), or a plugin or theme scanned on its own."""
    composer = info.get("composer") or {}
    req = {**(composer.get("require") or {}), **(composer.get("require-dev") or {})}
    site = any((root / n).exists() for n in ("wp-config.php", "wp-config-sample.php", "wp-content", "wp-includes"))
    core_pin = req.get("roots/wordpress") or req.get("johnpbloch/wordpress")
    kind = None
    if site or core_pin:
        kind = "site"
    elif (composer.get("type") or "").startswith("wordpress-") or any(
            re.search(r"^[ \t/*#@]*Plugin Name\s*:", (read_text(p) or "")[:8192], re.M) for p in sorted(root.glob("*.php"))):
        kind = "theme" if composer.get("type") == "wordpress-theme" else "plugin"
    elif (root / "style.css").is_file() and re.search(r"Theme Name\s*:", (read_text(root / "style.css") or "")[:8192]):
        kind = "theme"
    if not kind:
        return
    info["wordpress"], info["wp_kind"] = True, kind
    info["wp_core"] = (root / "wp-includes").is_dir()
    version = None
    vfile = read_text(root / "wp-includes" / "version.php") if info["wp_core"] else None
    m = re.search(r"\$wp_version\s*=\s*['\"]([\w.-]+)['\"]", vfile or "")
    if m:
        version = m.group(1)
    elif core_pin and re.fullmatch(r"\d+\.\d+(?:\.\d+)?", core_pin.strip()):
        version = core_pin.strip()
    info["wp_version"] = version
    rep.stack.append("WordPress " + (version or "?") if kind == "site" else "WordPress " + kind)


def detect_more(root, info, rep):
    """Rails, Spring Boot, ASP.NET Core, Go, and Firebase, from their project files at the root."""
    gemfile = read_text(root / "Gemfile") or ""
    if re.search(r"""^\s*gem\s+["']rails["']""", gemfile, re.M):
        lock = read_text(root / "Gemfile.lock") or ""
        m = re.search(r"^ {4}rails \((\d+\.\d+[\w.]*)\)", lock, re.M)
        info["rails"], info["rails_version"] = True, m.group(1) if m else None
        rep.stack.append("Rails " + (m.group(1) if m else "?"))
    build = "\n".join(read_text(root / n) or "" for n in ("pom.xml", "build.gradle", "build.gradle.kts"))
    if "spring-boot" in build or "org.springframework.boot" in build:
        info["spring"] = True
        rep.stack.append("Spring Boot")
    projects = sorted(set(root.glob("*.csproj")) | set(root.glob("*/*.csproj")) | set(root.glob("src/*/*.csproj")))
    web = [(p, read_text(p) or "") for p in projects]
    web = [(p, t) for p, t in web if "Microsoft.NET.Sdk.Web" in t or "Microsoft.AspNetCore" in t]
    if web:
        info["dotnet"] = True
        info["dotnet_targets"] = [(p.relative_to(root).as_posix(), f) for p, t in web
                                  for f in re.findall(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", t)]
        frameworks = sorted({f.strip() for _, fs in info["dotnet_targets"] for f in fs.split(";") if "$(" not in f and f.strip()})
        rep.stack.append("ASP.NET Core " + (", ".join(frameworks) or "?"))
    gomod = read_text(root / "go.mod") or ""
    if gomod:
        info["go"] = True
        info["gin"] = "github.com/gin-gonic/gin" in gomod
        names = [n for k, n in (("gin-gonic/gin", "Gin"), ("labstack/echo", "Echo"), ("go-chi/chi", "chi"),
                                ("gofiber/fiber", "Fiber")) if k in gomod]
        rep.stack.append("Go" + (" (" + ", ".join(names) + ")" if names else ""))
    if (root / "firebase.json").is_file() or any(root.glob("*.rules")) or (root / "database.rules.json").is_file():
        info["firebase"] = True
        rep.stack.append("Firebase")


# Rails maintenance policy, rubyonrails.org/maintenance (checked 2026-12-24): security fixes for these series only.
RAILS_SECURITY = {(8, 1): "10 October 2027", (8, 0): "31 January 2027"}
# .NET support policy, dotnet.microsoft.com/platform/support/policy/dotnet-core (checked 2026-12-24).
DOTNET_SUPPORTED = {10: "14 November 2028", 11: "14 November 2028"}


def check_more(root, files, info, rep):
    """Project checks for the short-note stacks: versions out of security support, and Gin's proxy trust."""
    v = info.get("rails_version")
    if v and re.match(r"\d+\.\d+", v):
        line = tuple(int(x) for x in re.match(r"(\d+)\.(\d+)", v).groups())
        if line not in RAILS_SECURITY and line < max(RAILS_SECURITY):
            rep.add("medium", "deps.rails-outdated", "Rails %s no longer gets security fixes" % v, "Gemfile.lock", None,
                    None, "Upgrade to Rails 8.1 (security fixes until 10 October 2027) or 8.0 (until 31 January 2027).")
    for rel, frameworks in info.get("dotnet_targets", []):
        for f in frameworks.split(";"):
            m = re.match(r"\s*net(?:coreapp)?(\d+)\.\d+", f)
            if m and int(m.group(1)) not in DOTNET_SUPPORTED and (f.strip().startswith("netcoreapp") or int(m.group(1)) < 10):
                rep.add("medium", "deps.dotnet-outdated", ".NET target %s is out of support" % f.strip(), rel, None, None,
                        "Move to .NET 10 (LTS, supported until 14 November 2028). .NET 8 and 9 stopped getting security "
                        "fixes on 10 November 2026.")
    if info.get("gin"):
        code = [t for rel, t in files if rel.endswith(".go") and not re.search(OTHER_TEST_PATH, rel)]
        if code and not any("SetTrustedProxies" in t for t in code):
            rep.add("low", "go.gin-trusts-all-proxies", "Gin trusts every proxy by default", "go.mod", None, None,
                    "Gin's docs: it \"trusts all proxies by default ... this is NOT safe\", so c.ClientIP() (and rate "
                    "limits keyed on it) can be faked with X-Forwarded-For. Call r.SetTrustedProxies([]string{\"10.0.0.1\"}) "
                    "with your proxy's address, or SetTrustedProxies(nil) when there is none.")


# WordPress releases, from wordpress.org/download/releases and the WordPress/WordPress tags (checked 2026-12-24).
# Only the newest series is supported; older ones get security fixes only as a courtesy. Update with every release.
WP_LATEST = ((7, 2), "7.2", "8 December 2026")


def check_wordpress_version(info, rep):
    v = info.get("wp_version")
    if not v or not re.match(r"\d+\.\d+", v) or "-" in v:
        return
    if tuple(int(x) for x in re.match(r"(\d+)\.(\d+)", v).groups()) < WP_LATEST[0]:
        rep.add("medium", "deps.wordpress-outdated", "WordPress %s is not the current series" % v, "wp-includes/version.php"
                if info.get("wp_core") else "composer.json", None, None,
                "Update to WordPress %s (%s) or later and turn on automatic updates. Only the newest series is officially "
                "supported; older ones get security fixes only as a courtesy." % (WP_LATEST[1], WP_LATEST[2]))


PY_DEP_FILES = ("requirements.txt", "requirements-prod.txt", "requirements/base.txt", "requirements/production.txt",
                "requirements/prod.txt", "pyproject.toml", "Pipfile", "setup.cfg", "setup.py")
PY_FRAMEWORKS = {"django": "Django", "fastapi": "FastAPI", "flask": "Flask"}


def detect_python(root, info, rep):
    """Django, FastAPI, and Flask from requirements files or pyproject.toml, with the pinned version if any."""
    text = "\n".join(read_text(root / n) or "" for n in PY_DEP_FILES if (root / n).is_file())
    info["python"] = bool(text.strip()) or (root / "manage.py").is_file()
    info["py_dep_file"] = next((n for n in PY_DEP_FILES if (root / n).is_file()), "manage.py")
    for key, label in PY_FRAMEWORKS.items():
        m = re.search(r"""(?im)^[\s"']*""" + key + r"""\b\s*(?:\[[^\]\n]*\])?\s*(?:(==|~=|>=|=\s*["']?\^?|<=?)\s*([\d.]+))?""", text)
        if key == "django" and not m and (root / "manage.py").is_file():
            info["django"], info["django_version"] = True, None
            rep.stack.append("Django")
            continue
        if m:
            info[key] = True
            exact = m.group(2) if m.group(1) and m.group(1).strip().startswith("==") else None
            if key == "django":
                info["django_version"] = exact
            rep.stack.append(label + " " + (m.group(2) or "?"))
    if info["python"] and not any(info.get(k) for k in PY_FRAMEWORKS):
        rep.stack.append("Python project")


# Django security releases, from djangoproject.com/download and /weblog (checked 2026-12-24).
# Supported lines and their newest version. Update this table with every Django security release.
DJANGO_LATEST = {(6, 1): "6.1.4", (6, 0): "6.0.11", (5, 2): "5.2.20"}
DJANGO_RELEASED = "2 December 2026"


def check_django_version(info, rep):
    v = version_tuple(info.get("django_version") or "")
    if not v:
        return
    latest = DJANGO_LATEST.get(v[:2])
    if latest is None:
        if v[:2] < max(DJANGO_LATEST):
            rep.add("medium", "deps.django-outdated", "Django %d.%d gets no security fixes" % v[:2], info["py_dep_file"], None, None,
                    "Upgrade to Django 5.2 LTS (security fixes until April 2028) or 6.1. Supported lines as of %s: %s."
                    % (DJANGO_RELEASED, ", ".join(DJANGO_LATEST.values())))
    elif v < version_tuple(latest):
        rep.add("medium", "deps.django-outdated", "Django %s is below the last security release (%s)" % (info["django_version"], latest),
                info["py_dep_file"], None, None, "Upgrade to %s (released %s). Check djangoproject.com/weblog for newer security releases."
                % (latest, DJANGO_RELEASED))


# Next.js security releases, from nextjs.org/blog and react.dev/blog (checked 2026-12-23).
# Only the newest 16.x and 15.x versions get fixes. Update this table with every Next.js security release.
NEXT_LATEST = {16: ("16.5.2", "15 December 2026"), 15: ("15.5.31", "15 December 2026")}
# First version without a known remote code execution bug, per release line. None: no fixed version in that line.
NEXT_RCE_FIXED = {(15, 0): "15.0.5", (15, 1): "15.1.9", (15, 2): "15.2.6", (15, 3): "15.3.6", (15, 4): "15.4.8",
                  (15, 5): "15.5.28", (16, 0): "16.0.7", (16, 2): None, (16, 3): "16.3.6", (16, 4): "16.4.1"}


def version_tuple(v):
    m = re.match(r"^\s*=?v?(\d+)\.(\d+)\.(\d+)\s*$", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


def check_next_version(info, rep):
    """Flag a Next.js version below the last security release. Ranges like ^16.0.0 are skipped: the lock file decides."""
    have = version_tuple(info.get("next_version"))
    if not have:
        return
    major, minor = have[0], have[1]
    latest = NEXT_LATEST.get(major)
    where = "package-lock.json" if info.get("next_from_lock") else "package.json"
    text = "%d.%d.%d" % have
    target = "Upgrade to %s or later (%s for 15.x), then check nextjs.org/blog for newer security releases." % (
        NEXT_LATEST[16][0], NEXT_LATEST[15][0])
    if (major, minor) in NEXT_RCE_FIXED:
        fixed = NEXT_RCE_FIXED[(major, minor)]
        if fixed is None or have < version_tuple(fixed):
            rep.add("high", "deps.next-rce", "Next.js %s has a known remote code execution bug" % text, where, None, None,
                    ("Fixed in %s for this line, but " % fixed if fixed else "This line has no fixed version, and ")
                    + "only the newest 16.x and 15.x versions get security fixes. " + target
                    + " If the site was online on this version, rotate its secrets.")
            return
    if latest is None and major < 15:
        rep.add("medium", "deps.next-outdated", "Next.js %s no longer gets security fixes" % text, where, None, None,
                "Next.js %d is unsupported. %s" % (major, target))
    elif latest and have < version_tuple(latest[0]):
        rep.add("medium", "deps.next-outdated", "Next.js %s is below the last security release" % text, where, None, None,
                "The newest security release is %s (%s); older versions miss its fixes and every fix before it. %s"
                % (latest[0], latest[1], target))


def check_dependencies(root, info, rep):
    check_next_version(info, rep)
    check_django_version(info, rep)
    check_wordpress_version(info, rep)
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


PUBLIC_ENV_NAME_RX = re.compile(r"\b(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|VITE|PUBLIC)_[A-Z0-9_]+\b")
STRONG_SECRET_RX = re.compile(r"(?:^|_)(?:SECRET|PRIVATE|PASS|PASSWORD|PASSWD|PWD)(?:_|$)|SERVICE_ROLE|SERVER_KEY")
TOKEN_NAME_RX = re.compile(r"(?:^|_)TOKEN(?:_|$)")
PUBLIC_TOKEN_OK_RX = re.compile(r"ANON_KEY|PUBLISHABLE|SITE_KEY|PUBLIC_KEY|MAPBOX")
PUBLIC_ENV_FIX = ("Bundlers put every public-prefixed variable the code uses into the JavaScript sent to browsers, "
                  "so treat this value as public. Move the check or call to the server, rename the variable without "
                  "the public prefix, and rotate the value.")


def public_env_kind(name):
    m = re.match(r"(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|VITE|PUBLIC)_(.+)$", name)
    if not m:
        return None
    rest = m.group(1)
    if STRONG_SECRET_RX.search(rest):
        return "secret"
    if TOKEN_NAME_RX.search(rest) and not PUBLIC_TOKEN_OK_RX.search(rest):
        return "token"
    return None


def bundled_code(rel):
    """Files a bundler may ship to the browser (test files are not shipped)."""
    low = rel.lower()
    return low.endswith(JS_SUFFIXES + (".html",)) and not re.search(TESTS_PATH, low) \
        and not re.search(r"(^|/)__tests__/|\.(?:test|spec)\.", low)


def check_public_env(env_files, files, rep):
    """Secret-sounding names with a public prefix. Returns the names the code uses now."""
    uses = {}
    for rel, text in files:
        if not bundled_code(rel):
            continue
        lines = text.splitlines()
        for m in PUBLIC_ENV_NAME_RX.finditer(text):
            n = line_of(text, m.start())
            if public_env_kind(m.group(0)) and not is_comment(lines[n - 1] if n <= len(lines) else ""):
                uses.setdefault(m.group(0), (rel, n, lines))
    defined = {}
    for rel, text in env_files:
        for key in parse_env(text):
            if public_env_kind(key) and key not in defined:
                defined[key] = (rel, env_line(text, key))
    for name, (rel, n, lines) in sorted(uses.items()):
        if public_env_kind(name) == "secret":
            rep.add("high", "env.public-secret", "Secret-sounding public variable used in code: " + name, rel, n,
                    snippet(lines, n), PUBLIC_ENV_FIX)
        else:
            rep.add("medium", "env.public-secret", "Token with a public prefix used in code: " + name, rel, n,
                    snippet(lines, n), "Check this token is meant to be public, like a Mapbox public token. "
                    "If it grants any access, move it to the server and rotate it.")
    for name, (rel, n) in sorted(defined.items()):
        if name in uses:
            continue
        if public_env_kind(name) == "secret":
            rep.add("medium", "env.public-secret", "Secret-sounding variable with a public prefix: " + name, rel, n,
                    name + "=...", "The code doesn't use it now, so it is not in the bundle, but one line of code would "
                    "publish it. Delete it or rename it without the public prefix. If it was used before, rotate it.")
        else:
            rep.add("low", "env.public-secret", "Token with a public prefix: " + name, rel, n, name + "=...",
                    "Check this token is meant to be public. If it grants any access, rename it without the public prefix.")
    return set(uses)


def check_git_history(root, tracked, used_now, rep):
    """A secret-sounding public variable that browser code used in an old commit was public while that code was live."""
    if tracked is None or not (root / ".git").exists():
        return
    found = {}
    for pattern in ("PUBLIC_", "VITE_", "REACT_APP_"):
        try:
            p = subprocess.run(["git", "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff",
                                "--date=short", "--format=@@commit %h %ad", "-G", pattern],
                               cwd=str(root), capture_output=True, timeout=60)
        except Exception:
            return
        if p.returncode != 0:
            continue
        commit, path = None, None
        for line in p.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("@@commit "):
                commit = line.split()[1:3]
            elif line.startswith("+++ "):
                path = line[6:] if line.startswith("+++ b/") else None
            elif line.startswith("+") and path and commit and bundled_code(path):
                for m in PUBLIC_ENV_NAME_RX.finditer(line):
                    name = m.group(0)
                    if public_env_kind(name) == "secret" and name not in used_now:
                        # git log lists newest first, so the last hit is the commit that first added it
                        found[name] = (commit[0], commit[1] if len(commit) > 1 else "?", path)
    for name, (h, date, path) in sorted(found.items()):
        rep.add("high", "git.public-secret-history", "Secret-sounding public variable was used in code in an old commit: " + name,
                path, None, "added in commit %s (%s)" % (h, date),
                "While that code was live, the value was in the JavaScript sent to browsers, and old deployments may still "
                "serve it. Treat it as leaked: rotate it, remove it from env files, and delete old deployments.")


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


PASSWORD_PARAM_RX = re.compile(r"\b(?:\w+_)?(?:pass|password|passwd|passcode|pwd|pin|secret)\b\s+(?:text|varchar|character|char)\b", re.I)
PERM_SQL_RX = re.compile(r"auth\.(?:uid|jwt|role)\s*\(|request\.jwt\.claims|\bhas_role\b|\bis_admin\b"
                         r"|raise\s+exception|if\s+not\s+[\w.]+\s*\(", re.I)


def sql_anon_callable(name, all_sql):
    """Supabase lets anon run new public functions unless execute is revoked, so assume yes unless revoked."""
    n = r"(?:\"?\w+\"?\.)?\"?" + re.escape(name) + r"\b"
    granted = re.search(r"grant\s+[^;]*\bon\s+function\s+" + n + r"[^;]*\bto\b[^;]*\b(?:anon|public)\b", all_sql, re.I)
    revoked = re.search(r"revoke\s+[^;]*\bon\s+function\s+" + n + r"[^;]*\bfrom\b[^;]*\b(?:anon|public)\b", all_sql, re.I)
    return bool(granted) or not revoked


def check_sql(sql_files, info, rep):
    if not info.get("supabase") or not sql_files:
        return
    all_sql = "\n".join(t for _, t in sql_files)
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
                    sig = re.match(r"create\s+(?:or\s+replace\s+)?function\s+(?:\"?\w+\"?\.)?\"?(\w+)\"?\s*\(([^)]*)", chunk, re.I)
                    fname = sig.group(1) if sig else ""
                    pw_anon = bool(sig and PASSWORD_PARAM_RX.search(sig.group(2)) and sql_anon_callable(fname, all_sql))
                    if pw_anon:
                        rep.add("medium", "sql.definer-password-anon", "Password-checking function that anyone can call",
                                rel, n, snippet(lines, n),
                                "Anyone with the public anon key can call it as often as they like, so a shared password "
                                "can be guessed, and Supabase has no rate limit on RPC calls. Use a Supabase login instead, "
                                "put an admin role in app_metadata, check it with auth.jwt() inside the function, and grant "
                                "execute to authenticated only.")
                    if not re.search(r"set\s+search_path", chunk, re.I):
                        rep.add("high", "sql.definer-search-path", "SECURITY DEFINER function without a fixed search_path",
                                rel, n, snippet(lines, n),
                                "Add SET search_path = '' and schema-qualify names; definer functions bypass RLS.")
                    elif not pw_anon:
                        if re.search(r"returns\s+trigger\b", chunk, re.I):
                            rep.add("info", "sql.definer", "SECURITY DEFINER trigger function", rel, n, snippet(lines, n),
                                    "Triggers can't be called through the API. Keep the search_path fixed and the body short.")
                        elif PERM_SQL_RX.search(chunk) and not sql_anon_callable(fname, all_sql):
                            rep.add("info", "sql.definer", "SECURITY DEFINER function with a permission check", rel, n,
                                    snippet(lines, n), "It fixes search_path, checks permission inside, and anon can't call it. Keep it that way.")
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
    if rel.lower().endswith(".py"):
        any_origin = re.search(r"""allow_origins\s*=\s*\[\s*["']\*["']|CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True"""
                               r"""|\borigins\s*=\s*["']\*["']""", text)
        creds = re.search(r"allow_credentials\s*=\s*True|CORS_ALLOW_CREDENTIALS\s*=\s*True|supports_credentials\s*=\s*True", text)
        if any_origin and creds:
            n = line_of(text, any_origin.start())
            rep.add("high", "cors.any-credentials", "CORS allows any origin together with credentials", rel, n,
                    snippet(text.splitlines(), n), "List exact origins (allow_origins, CORS_ALLOWED_ORIGINS); never any "
                    "origin together with credentials.")
        return
    if rel.lower().endswith((".cs",) + JVM_SUFFIXES):
        # Reflecting every origin while sending cookies lets any site act as the logged-in user.
        any_origin = re.search(r"SetIsOriginAllowed\s*\(\s*(?:_|\w+)\s*=>\s*true\s*\)"
                               r"|allowedOriginPatterns\s*\(\s*\"\*\"|setAllowedOriginPatterns\s*\([^)]*\"\*\"", text)
        creds = re.search(r"AllowCredentials\s*\(\s*\)|allowCredentials\s*\(\s*true\s*\)|setAllowCredentials\s*\(\s*true", text)
        if any_origin and creds:
            n = line_of(text, any_origin.start())
            rep.add("high", "cors.any-credentials", "CORS allows any origin together with credentials", rel, n,
                    snippet(text.splitlines(), n), "List exact origins (WithOrigins, allowedOrigins); never allow every "
                    "origin together with credentials.")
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
CLIENT_PW_RULE_RX = re.compile(r"\b\w*password\w*\.length\s*(?:>=|>|<=|<)\s*\d+|/\[A-Z\]/\.test\(\s*\w*password", re.I)
HEAD_COUNT_RX = re.compile(r"count\s*:\s*['\"]exact['\"]")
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
    if is_client and re.search(r"\.auth\.(?:signUp|updateUser)\s*\(", text):
        m = CLIENT_PW_RULE_RX.search(text)
        if m:
            n = line_of(text, m.start())
            rep.add("info", "supabase.client-password-rules", "Password rules are checked only in the browser", rel, n,
                    snippet(lines, n), "Anyone can call Supabase Auth directly and skip this check. Set the minimum length "
                    "(and leaked-password protection) in the Supabase Auth settings. NIST prefers length over character rules.")
    if is_client and "admin" in low and HEAD_COUNT_RX.search(text) and re.search(r"head\s*:\s*true", text):
        m = HEAD_COUNT_RX.search(text)
        n = line_of(text, m.start())
        rep.add("low", "supabase.admin-count-anon", "Admin page counts rows straight from the browser", rel, n,
                snippet(lines, n), "With correct RLS this count shows 0 or only the admin's own rows, which looks like a bug. "
                "Don't fix it by opening the table. Count in an admin-only RPC or server code instead.")
    if re.search(r"(?:require\(\s*|from\s+)['\"](?:node:)?child_process['\"]", text):
        for m in re.finditer(r"\bexec(?:Sync)?\s*\(", text):
            n = line_of(text, m.start())
            # A command built with ${} or + is already the High finding node.exec-interp.
            if re.match(r"exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", text[m.start():]):
                continue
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


FIND_BY_ID_RX = re.compile(r"\b[A-Z]\w*::(?:find|findOrFail|findOr|findMany)\s*\(\s*\$\w+(?:\[\s*['\"](\w+)['\"]\s*\])?")
AUTH_PHP_RX = re.compile(
    r"authorize\s*\(|Gate::|->can\s*\(|->cannot\s*\(|['\"]can:|authorizeResource|->user\(\)->\w+\(\)|auth\(\)->user\(\)->\w+\(\)"
    r"|Auth::user\(\)->\w+\(\)|whereBelongsTo|where\(\s*['\"](?:user_id|owner_id|tenant_id|team_id|restaurant_id|branch_id|company_id)['\"]")


TRUST_ALL_RX = re.compile(r"trustProxies\(\s*at:\s*['\"]\*{1,2}['\"]|\$proxies\s*=\s*['\"]\*{1,2}['\"]"
                          r"|['\"]proxies['\"]\s*=>\s*['\"]\*{1,2}['\"]")
IP_USE_RX = re.compile(r"->ip\(\)|throttle:|RateLimiter::|Limit::per")
OPTIONAL_CHECK_RX = re.compile(r"if\s*\(\s*!?\s*config\(\s*['\"]([\w.\-]+)['\"]")
SECURITY_CALL_RX = re.compile(r"RateLimiter::|siteverify|recaptcha|turnstile|hcaptcha|captcha|->throttle", re.I)
IDENTITY_RX = r"(?:email|username|user_name|phone|account)"


def check_proxies_and_limits(php, rep):
    app = [(rel, t) for rel, t in php if not re.search(TESTS_PATH, rel)]
    uses_ip = any(IP_USE_RX.search(t) for _, t in app)
    for rel, text in app:
        m = TRUST_ALL_RX.search(text)
        if m:
            n = line_of(text, m.start())
            rep.add("medium" if uses_ip else "low", "laravel.trust-all-proxies",
                    "Every proxy is trusted, so visitors can fake their IP", rel, n, snippet(text.splitlines(), n),
                    "If no CDN or load balancer sits in front, remove trustProxies(at: '*'). If one does, list its IP ranges "
                    "instead of '*'. Otherwise anyone can send X-Forwarded-For and reset every IP-based limit.")
    for rel, text in app:
        lines, seen = text.splitlines(), set()
        # Server code only: a view that loads a CAPTCHA widget when a key is set is not the check itself.
        server_code = rel.startswith(("app/", "routes/")) and not rel.endswith(BLADE_SUFFIXES)
        for m in (OPTIONAL_CHECK_RX.finditer(text) if server_code else ()):
            key = m.group(1)
            window = text[m.end(): m.end() + 500]
            if key in seen or not (SECURITY_CALL_RX.search(window) or re.search(r"rate_?limit|captcha|turnstile|throttl", key, re.I)):
                continue
            seen.add(key)
            n = line_of(text, m.start())
            rep.add("info", "laravel.optional-security-check", "Security check runs only when a setting is on: " + key,
                    rel, n, snippet(lines, n),
                    "Make sure production sets " + key + ". Safer: fail closed, so a missing setting blocks the request "
                    "(for CAPTCHA) or falls back to a default limit.")
        if not re.search(r"RateLimiter::|Limit::per", text) or not re.search(r"login|attempt", text, re.I):
            continue
        combined = user_only = ip_only = None
        for i, ln in enumerate(lines, 1):
            has_ip = "->ip()" in ln
            has_id = re.search(IDENTITY_RX, ln, re.I)
            is_key = re.search(r"->by\(|RateLimiter::\w+\(|\$\w*key\w*\s*=|throttleKey", ln, re.I)
            if has_ip and has_id and combined is None:
                combined = i
            elif is_key and has_id and not has_ip:
                user_only = i
            elif is_key and has_ip and not has_id:
                ip_only = i
        if combined and not (user_only or ip_only):
            rep.add("low", "laravel.login-key-combined", "Login limit counts username and IP together", rel, combined,
                    snippet(lines, combined),
                    "An attacker with many IPs gets fresh tries on one account. Keep this limit and add a second, looser "
                    "one per username, for example 20 failed tries per hour.")


def check_htaccess(files, rep):
    for rel, text in files:
        if rel == "public/.htaccess" and not re.search(r"%\{HTTPS\}|X-Forwarded-Proto|%\{SERVER_PORT\}|https://%\{HTTP_HOST\}",
                                                       text, re.I):
            rep.add("info", "laravel.htaccess-no-https", "public/.htaccess has no HTTP to HTTPS redirect", rel, 1, None,
                    "Turn on Force HTTPS in your hosting panel, or add after RewriteEngine On: "
                    "RewriteCond %{HTTPS} !=on and RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]. "
                    "Skip this if a CDN or the server config already redirects.")


def php_code_marks(text):
    """Positions of ; { } outside PHP strings and comments, plus the {...} pairs."""
    marks, pairs, stack = [], {}, []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
        elif (c == "/" and text[i + 1:i + 2] == "/") or (c == "#" and text[i + 1:i + 2] != "["):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif c == "/" and text[i + 1:i + 2] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 1
        elif c in ";{}":
            marks.append(i)
            if c == "{":
                stack.append(i)
            elif c == "}" and stack:
                pairs[stack.pop()] = i
        i += 1
    return marks, pairs


ADMIN_PREFIX_RX = re.compile(r"""(?:->|::)prefix\(\s*['"]/?admin\b[^'"]*['"]\s*\)|['"]prefix['"]\s*=>\s*['"]/?admin\b""")
MIDDLEWARE_ARGS_RX = re.compile(r"""middleware\(\s*(\[[^\]]*\]|[^)]*)\)|['"]middleware['"]\s*=>\s*(\[[^\]]*\]|['"][^'"]*['"])""")
AUTH_MW_WORDS_RX = re.compile(r"auth|admin|can:|role|permission|ensure|staff|filament", re.I)


def has_auth_middleware(chunk):
    return any(AUTH_MW_WORDS_RX.search(m.group(1) or m.group(2) or "") for m in MIDDLEWARE_ARGS_RX.finditer(chunk))


def controllers_protect_themselves(body, php_by_name):
    """True when every controller named in the group sets auth middleware itself."""
    names = set(re.findall(r"\b(\w+Controller)::class", body))
    if not names:
        return False
    for name in names:
        text = php_by_name.get(name + ".php")
        if not text or not re.search(r"""middleware\([^)]*['"](?:auth|can:|role)|Middleware\(\s*['"](?:auth|can:|role)""", text):
            return False
    return True


def check_admin_routes(php, rep):
    php_by_name = {Path(rel).name: t for rel, t in php}
    for rel, text in php:
        if not (rel.startswith("routes/") or rel in ("bootstrap/app.php",) or rel.startswith("app/Providers/")):
            continue
        marks, pairs = php_code_marks(text)
        for m in ADMIN_PREFIX_RX.finditer(text):
            p = m.start()
            start = max([x for x in marks if x < p] or [0])
            after = [x for x in marks if x > m.end()]
            end = after[0] if after else len(text)
            chain = text[start:end]
            if has_auth_middleware(chain):
                continue
            # An outer group with auth middleware protects everything inside it.
            protected = False
            for o, c in pairs.items():
                if o < p < c:
                    head_start = max([x for x in marks if x < o] or [0])
                    if has_auth_middleware(text[head_start:o]):
                        protected = True
                        break
            if protected:
                continue
            body = text[end:pairs[end]] if end in pairs else ""
            loaded = re.search(r"base_path\(\s*['\"]([^'\"]+\.php)['\"]", chain)
            if loaded:
                body += php_by_name.get(Path(loaded.group(1)).name, "")
            if has_auth_middleware(body) or controllers_protect_themselves(body, php_by_name):
                continue
            n = line_of(text, p)
            rep.add("medium", "laravel.admin-routes-no-auth", "Admin route group with no visible auth middleware",
                    rel, n, snippet(text.splitlines(), n),
                    "Add ->middleware(['auth', 'can:admin']) (or your admin middleware) to the group, or check that every "
                    "controller in it requires a login. Admin URLs are easy to guess.")


STATE_WORD_RX = re.compile(r"(?<![a-z])(delete|destroy|remove|approve|reject|activate|deactivate|toggle|publish|unpublish"
                           r"|ban|unban|purge|logout|log-out|signout|sign-out)(?![a-z])")
STATE_ACTION_RX = re.compile(r"""['"@](destroy|delete|remove\w*|approve|reject|activate|deactivate|toggle\w*|publish|unpublish"""
                             r"""|ban|unban|purge|logout)['"]""", re.I)


def check_get_routes(php, rep):
    for rel, text in php:
        if not rel.startswith("routes/"):
            continue
        lines = text.splitlines()
        for m in re.finditer(r"Route::get\(\s*(['\"])(.*?)\1", text):
            n = line_of(text, m.start())
            if is_comment(lines[n - 1]):
                continue
            end = text.find(";", m.end())
            stmt = text[m.start(): end if end != -1 else m.end() + 300]
            uri, action = m.group(2).lower(), STATE_ACTION_RX.search(stmt)
            word = STATE_WORD_RX.search(uri)
            if not word and not action:
                continue
            # A page that asks "are you sure?" before a POST is fine.
            if re.search(r"""['"@](?:confirm\w*|show\w*|edit|create|index)['"]|view\(""", stmt, re.I) and not action:
                continue
            what = (word.group(1) if word else action.group(1)).lower()
            logout = what in ("logout", "log-out", "signout", "sign-out")
            rep.add("low" if logout else "medium", "laravel.get-changes-state",
                    "GET route that seems to change data: " + m.group(2), rel, n, snippet(lines, n),
                    "Use Route::post (or delete, patch) with a form and @csrf. Laravel's CSRF check skips GET, so a link, "
                    "an image tag, or a chat app's link preview can trigger this route for a logged-in user.")


LIVEWIRE_ID_RX = re.compile(r"^[ \t]*public\s+(?:\??(?:int|string|integer)(?:\|(?:int|string|null))*\s+)?\$((?:\w*_id)|(?:\w*Id)|id)\b",
                            re.M)


def check_livewire_ids(php, rep):
    for rel, text in php:
        if "Livewire\\" not in text or not re.search(r"extends\s+Component\b", text):
            continue
        lines = text.splitlines()
        for m in LIVEWIRE_ID_RX.finditer(text):
            n = line_of(text, m.start())
            above = "\n".join(lines[max(0, n - 4):n])
            if re.search(r"#\[\s*(?:Locked|Url)\b", above):
                continue
            name = m.group(1)
            loads = re.search(r"(?:find\w*|where\w*)\([^;]*\$this->" + re.escape(name) + r"\b", text)
            checked = re.search(r"authorize\(|Gate::|->can\(", text)
            sev = "medium" if loads and not checked else "low"
            rep.add(sev, "livewire.unlocked-id", "Livewire public property holds an ID without #[Locked]: $" + name,
                    rel, n, snippet(lines, n),
                    "Users can change public properties from the browser. Add #[Locked] above it "
                    "(use Livewire\\Attributes\\Locked), or store the model itself (public Post $post), which Livewire "
                    "protects. Authorize the record in each action too.")


def check_alpine_csp(files, info, rep):
    """The standard Alpine build needs 'unsafe-eval', so it breaks under a strict CSP."""
    deps = info.get("js_deps") or {}
    texts = [(rel, t) for rel, t in files if not re.search(TESTS_PATH, rel)]
    csp_build = "@alpinejs/csp" in deps or any("@alpinejs/csp" in t for _, t in texts)
    std = "alpinejs" in deps or any(re.search(r"""from\s+['"]alpinejs['"]|src=["'][^"']*/alpinejs@""", t) for _, t in texts)
    if csp_build or not std:
        return
    for rel, text in texts:
        if not rel.lower().endswith(PHP_SUFFIXES + JS_SUFFIXES):
            continue
        for m in re.finditer(r"script-src\b([^;\n\"`]*)", text):
            n = line_of(text, m.start())
            lines = text.splitlines()
            if is_comment(lines[n - 1]):
                continue
            if "'unsafe-eval'" in m.group(1):
                rep.add("info", "alpine.csp-build", "CSP allows 'unsafe-eval', probably for the standard Alpine.js build", rel, n,
                        snippet(lines, n), "Switch to the Alpine CSP build (npm install @alpinejs/csp, then import Alpine "
                        "from '@alpinejs/csp') and drop 'unsafe-eval'. Move complex x-data logic into Alpine.data().")
            else:
                rep.add("low", "alpine.csp-build", "Standard Alpine.js build next to a CSP without 'unsafe-eval'", rel, n,
                        snippet(lines, n), "The standard build needs 'unsafe-eval', so Alpine stops working once this CSP is "
                        "enforced, and someone may 'fix' it by adding 'unsafe-eval'. Switch to the CSP build "
                        "(npm install @alpinejs/csp, then import Alpine from '@alpinejs/csp'), and move complex x-data logic "
                        "into Alpine.data() components.")
            break


SECURITY_HEADERS_RX = re.compile(r"\bhelmet\b|useSecurityHeaders\s*\(|['\"]x-powered-by['\"]|Content-Security-Policy", re.I)
NEST_BODY_RX = re.compile(r"@Body\(\s*(?:['\"][\w.-]*['\"]\s*)?\)\s*(?:readonly\s+)?\w+\s*(?::\s*([\w.<>\[\], |]+?))?\s*[,)=]")
LOOSE_TYPES_RX = re.compile(r"^(?:any|object|unknown|Object|Record<.*>|\{.*\})$")


def check_node(files, info, rep):
    """Project-level Node checks: missing security headers, and Nest bodies that skip validation."""
    if not (info.get("express") or info.get("nest")):
        return
    code = [(rel, text) for rel, text in files if rel.lower().endswith(JS_SUFFIXES) and not re.search(NODE_TEST_PATH, rel)]
    if not any(SECURITY_HEADERS_RX.search(text) for _, text in code):
        if info.get("nest"):
            rep.add("low", "node.no-security-headers", "No security headers (NestJS)", "package.json", None, None,
                    "Call app.useSecurityHeaders() right after NestFactory.create() (Nest 12.1 and later), or app.use(helmet()). "
                    "It also removes X-Powered-By.")
        else:
            rep.add("low", "node.no-security-headers", "No security headers (Express)", "package.json", None, None,
                    "Add app.use(helmet()) before your routes. Express sets no security headers by default and sends "
                    "X-Powered-By: Express.")
    if not info.get("nest"):
        return
    # With only StandardSchemaValidationPipe, a @Body() without a schema option passes through unchecked.
    schema_only = (any("StandardSchemaValidationPipe" in t for _, t in code)
                   and not any(re.search(r"\bnew\s+ValidationPipe\s*\(", t) for _, t in code))
    for rel, text in code:
        lines = text.splitlines()
        for m in NEST_BODY_RX.finditer(text):
            kind = (m.group(1) or "").strip()
            if kind and not LOOSE_TYPES_RX.match(kind) and not schema_only:
                continue
            n = line_of(text, m.start())
            why = ("there is no schema option, and StandardSchemaValidationPipe passes such bodies through unchanged"
                   if kind and schema_only else "its type (%s) has no validation rules" % (kind or "none"))
            rep.add("low", "nest.body-unvalidated", "Request body is not validated", rel, n, snippet(lines, n),
                    "Validate it: @Body({ schema: createOrderSchema }) with StandardSchemaValidationPipe, or a DTO class "
                    "with class-validator rules and ValidationPipe. Here " + why + ".")


DJANGO_DEPLOY_SETTINGS = ("SECURE_HSTS_SECONDS", "SECURE_SSL_REDIRECT", "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE")
PY_HEADERS_RX = re.compile(r"talisman|\bsecure\.|SecurityMiddleware|Strict-Transport-Security|Content-Security-Policy|X-Frame-Options", re.I)
PY_LIMIT_RX = re.compile(r"ratelimit|rate_limit|limiter|slowapi|django.axes|\baxes\b|throttl", re.I)


def check_python(root, files, info, rep):
    """Project-level Python checks: Django deployment settings, headers, and login rate limits."""
    if not any(info.get(k) for k in PY_FRAMEWORKS):
        return
    code = [(rel, text) for rel, text in files if rel.endswith(".py") and not re.search(PY_TEST_PATH, rel)]
    deps = "\n".join(read_text(root / n) or "" for n in PY_DEP_FILES if (root / n).is_file())
    if info.get("django"):
        settings = [(rel, text) for rel, text in code if re.search(r"(^|/)settings(?:/[^/]+|\w*)\.py$", rel)
                    and not re.search(PY_DEV_PATH, rel)]
        if settings:
            joined = "\n".join(t for _, t in settings)
            missing = [k for k in DJANGO_DEPLOY_SETTINGS
                       if not re.search(r"(?m)^\s*" + k + r"\s*=\s*(?!False\b|0\b)\S", joined)]
            if "MIDDLEWARE" in joined and "SecurityMiddleware" not in joined:
                missing.insert(0, "django.middleware.security.SecurityMiddleware")
            if re.search(r"(?im)^\s*djangorestframework\b", deps) and "DEFAULT_PERMISSION_CLASSES" not in joined:
                rep.add("medium", "py.drf-allow-any", "Django REST Framework allows anyone by default", settings[0][0],
                        None, None, "DRF's default permission is AllowAny, so every API view without permission_classes is "
                        "public. Set REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions."
                        "IsAuthenticated']} and open single views on purpose.")
            if missing:
                rep.add("low", "py.django-deploy-settings", "Django production security settings not set", settings[0][0],
                        None, None, "Not set in the production settings: " + ", ".join(missing) + ". Set them (from the "
                        "environment is fine) and run python manage.py check --deploy against the production settings.")
    elif not any(PY_HEADERS_RX.search(t) for _, t in code):
        rep.add("low", "py.no-security-headers", "No security headers", info["py_dep_file"], None, None,
                "Add HSTS, a CSP, X-Content-Type-Options and X-Frame-Options (a small middleware, or Flask-Talisman for "
                "Flask), and set the session cookie to Secure.")
    if not PY_LIMIT_RX.search(deps) and not any(PY_LIMIT_RX.search(t) for _, t in code):
        rep.add("low", "py.no-rate-limit", "No rate limiting found", info["py_dep_file"], None, None,
                "Limit login, password reset, and OTP attempts (django-axes or django-ratelimit, slowapi for FastAPI, "
                "Flask-Limiter). Django does not throttle logins by itself. See references/api-abuse.md for numbers.")


WP_HEADERS_RX = re.compile(r"Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options", re.I)
WP_LOGIN_LIMIT_RX = re.compile(r"limit-login|loginizer|wordfence|wp-fail2ban|all-in-one-wp-security|better-wp-security"
                               r"|solid-security|wp_login_failed|two-factor|wp-2fa|wp_authenticate_user", re.I)


def wp_define(text, name):
    """The value given to define('NAME', ...), as written, plus its line number."""
    m = re.search(r"define\s*\(\s*['\"]" + name + r"['\"]\s*,\s*(.+?)\s*\)\s*;", text)
    return (m.group(1).strip(), line_of(text, m.start())) if m else (None, None)


def check_wordpress(root, files, info, rep, tracked):
    """Project-level WordPress checks: wp-config.php settings, committed secrets, headers, and login limits.
    A plugin or theme scanned on its own only gets the rules."""
    if info.get("wp_kind") != "site":
        return
    cfg_rel = "wp-config.php"
    cfg = read_text(root / cfg_rel) if (root / cfg_rel).is_file() else None
    if cfg:
        lines = cfg.splitlines()
        debug, n = wp_define(cfg, "WP_DEBUG")
        if debug and debug.lower() == "true":
            why = []
            display = wp_define(cfg, "WP_DEBUG_DISPLAY")[0]
            if not display or display.lower() != "false":
                why.append("errors are shown to visitors (WP_DEBUG_DISPLAY is true unless set to false)")
            log = wp_define(cfg, "WP_DEBUG_LOG")[0]
            if log and log.lower() == "true":
                why.append("the log goes to wp-content/debug.log, which anyone can download unless the server blocks it")
            rep.add("medium", "wp.debug-on", "Debug mode on in wp-config.php", cfg_rel, n, snippet(lines, n),
                    "Set WP_DEBUG to false on the live site (WordPress advises against debug tools on live sites)"
                    + (": " + "; ".join(why) if why else "") + ". If you need a log, write it outside the web root "
                    "(WP_DEBUG_LOG set to a path) with WP_DEBUG_DISPLAY false.")
        if "put your unique phrase here" in cfg:
            n = line_of(cfg, cfg.index("put your unique phrase here"))
            rep.add("low", "wp.salts-placeholder", "Security keys and salts still hold the sample text", cfg_rel, n,
                    snippet(lines, n), "Paste fresh values from https://api.wordpress.org/secret-key/1.1/salt/ (or keep "
                    "them in environment variables). WordPress falls back to random values stored in the database, so "
                    "anyone who can read the database can forge login cookies.")
        edit = (wp_define(cfg, "DISALLOW_FILE_EDIT")[0] or "").lower()
        mods = (wp_define(cfg, "DISALLOW_FILE_MODS")[0] or "").lower()
        if edit != "true" and mods != "true":
            rep.add("low", "wp.file-edit-on", "Admins can edit plugin and theme code from the dashboard", cfg_rel, None,
                    None, "Add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php, so a stolen admin login can't "
                    "write PHP from the browser. (DISALLOW_FILE_MODS also blocks installs and updates from the admin.)")
        if tracked is not None and cfg_rel in tracked:
            pw = re.search(r"define\s*\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"]([^'\"]+)['\"]", cfg)
            salt = re.search(r"define\s*\(\s*['\"](?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)['\"]\s*,\s*"
                             r"['\"](?!put your unique phrase here)[^'\"]{16,}['\"]", cfg)
            hit = pw or salt
            if hit:
                n = line_of(cfg, hit.start())
                rep.add("high", "wp.config-committed", "wp-config.php with real secrets is in git", cfg_rel, n, None,
                        "Remove it from git (git rm --cached wp-config.php, then add it to .gitignore), read the "
                        "secrets from environment variables, change the database password, and generate new salts "
                        "(every user is logged out). Old commits still hold the old values.")
    code = [(rel, t) for rel, t in files if rel.lower().endswith((".php", ".htaccess", ".conf")) or rel.endswith(".htaccess")]
    if not any(WP_HEADERS_RX.search(t) for _, t in code):
        rep.add("low", "wp.no-security-headers", "No security headers", cfg_rel if cfg else None, None, None,
                "WordPress sends X-Frame-Options only on the login and admin screens. Add HSTS, a CSP, "
                "X-Content-Type-Options, and frame-ancestors at the web server (assets/nginx), the CDN, or a send_headers hook.")
    plugin_dirs = [p.name for d in ("wp-content/plugins", "wp-content/mu-plugins") if (root / d).is_dir()
                   for p in (root / d).iterdir()]
    if not any(WP_LOGIN_LIMIT_RX.search(n) for n in plugin_dirs) and not any(WP_LOGIN_LIMIT_RX.search(t) for _, t in code):
        rep.add("low", "wp.no-login-limit", "No login attempt limit found", cfg_rel if cfg else None, None, None,
                "WordPress core does not limit failed logins. Add a limit (a login-limit or security plugin, fail2ban, or "
                "the CDN or WAF) and two-factor login for admins. See references/api-abuse.md for numbers.")


def check_laravel(files, info, rep):
    if not info.get("laravel"):
        return
    php = [(rel, t) for rel, t in files if rel.endswith(".php")]
    check_proxies_and_limits(php, rep)
    check_htaccess(files, rep)
    check_admin_routes(php, rep)
    check_get_routes(php, rep)
    check_livewire_ids(php, rep)
    for rel, text in php:
        if "/Http/Controllers/" not in "/" + rel:
            continue
        m = FIND_BY_ID_RX.search(text)
        if m and not AUTH_PHP_RX.search(text):
            n = line_of(text, m.start())
            key = m.group(1)
            if key and re.search(r"['\"]" + re.escape(key) + r"['\"]\s*=>[^\n]*exists:", text):
                # A lookup of a record the input points to (a parent category, a product), checked with exists:
                rep.add("low", "laravel.idor", "Record loaded by an ID from validated input, with no visible permission check",
                        rel, n, snippet(text.splitlines(), n),
                        "Fine for shared data like categories, because exists: only proves the record is real. If it belongs to a user or tenant, scope the query to them.")
            else:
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

DEV_ONLY_FIX = ("Dev-only: it doesn't ship to users, but it runs on your machine and in CI, so update it when you can. "
                "Fix the packages that ship first.")


def dev_level(level):
    """A dev-only package doesn't reach users, so it ranks one step lower."""
    return {"high": "medium", "medium": "low"}.get(level, "low")


def composer_advisories(composer, root, no_dev):
    """Return {package: [(severity, title, affected versions), ...]}, one list entry per advisory."""
    cmd = [composer, "audit", "--locked", "--format=json", "--no-interaction"] + (["--no-dev"] if no_dev else [])
    p = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=180)
    data = json.loads(p.stdout or "{}")
    adv = data.get("advisories") or {}
    found = {}
    if isinstance(adv, dict):
        for pkg, lst in adv.items():
            for a in (lst.values() if isinstance(lst, dict) else lst):
                found.setdefault(pkg, []).append(((a.get("severity") or "").lower(),
                                                  a.get("title") or a.get("cve") or "",
                                                  a.get("affectedVersions") or ""))
    return found


def composer_level(sev):
    return "high" if sev in ("critical", "high", "") else ("medium" if sev == "medium" else "low")


def npm_fix(v):
    """npm audit says whether a fix exists and which version brings it."""
    fix = v.get("fixAvailable")
    if isinstance(fix, dict) and fix.get("name"):
        text = "Update %s to %s" % (fix["name"], fix.get("version") or "the fixed version")
        if fix.get("isSemVerMajor"):
            return text + ". That is a major version, so check its upgrade notes and run your tests."
        return text + " (npm audit fix does this)."
    if fix is True:
        return "Run npm audit fix."
    return ("No fixed version yet. Check whether you can remove or replace the package, "
            "and watch for a release.")


def npm_vulns(npm, root, omit_dev):
    cmd = [npm, "audit", "--json"] + (["--omit=dev"] if omit_dev else [])
    p = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=180)
    data = json.loads(p.stdout or "{}")
    if "error" in data and not data.get("vulnerabilities"):
        raise RuntimeError(str(data.get("error"))[:120])
    return data.get("vulnerabilities") or {}


def run_audits(root, rep):
    """Report packages that ship to users apart from dev-only ones (linters, test tools, build tools)."""
    composer = shutil.which("composer")
    if (root / "composer.lock").exists():
        if not composer:
            rep.notes.append("composer audit skipped: composer is not installed.")
        else:
            try:
                found = composer_advisories(composer, root, no_dev=False)
                try:
                    prod = set(composer_advisories(composer, root, no_dev=True))
                except Exception:
                    prod = set(found)
                    rep.notes.append("composer audit --no-dev failed, so every package is counted as shipping.")
                # One finding per package, not per advisory, so one package with many advisories
                # can't fill the per-rule limit and hide the other packages.
                order = ["high", "medium", "low"]
                for pkg in sorted(found):
                    advs = sorted(found[pkg], key=lambda a: order.index(composer_level(a[0])))
                    sev, title, affected = advs[0]
                    level = composer_level(sev)
                    count = "%d advisories" % len(advs) if len(advs) > 1 else "1 advisory"
                    detail = "%s, worst: %s. %s" % (count, sev or "not given (counted as high)", title.rstrip("."))
                    if affected:
                        detail += ". Affected versions: " + affected
                    if pkg in prod:
                        rep.add(level, "audit.composer", "Vulnerable PHP package: %s (%s)" % (pkg, count), "composer.lock",
                                None, detail[:240], "Update it (composer update " + pkg + ") and re-run composer audit, "
                                "which lists every advisory.")
                    else:
                        rep.add(dev_level(level), "audit.composer-dev", "Vulnerable dev-only PHP package: %s (%s)"
                                % (pkg, count), "composer.lock", None, detail[:240], DEV_ONLY_FIX)
                if found:
                    ships = len([p for p in found if p in prod])
                    rep.notes.append("composer audit: %d vulnerable packages ship to users, %d are dev-only (%d advisories)."
                                     % (ships, len(found) - ships, sum(len(v) for v in found.values())))
                else:
                    rep.notes.append("composer audit: no known vulnerable packages.")
            except Exception as exc:
                rep.notes.append("composer audit could not run: " + str(exc)[:120])
    npm = shutil.which("npm")
    if (root / "package-lock.json").exists():
        if not npm:
            rep.notes.append("npm audit skipped: npm is not installed.")
        else:
            try:
                vulns = npm_vulns(npm, root, omit_dev=False)
                try:
                    prod = set(npm_vulns(npm, root, omit_dev=True)) if vulns else set()
                except Exception:
                    prod = set(vulns)
                    rep.notes.append("npm audit --omit=dev failed, so every package is counted as shipping.")
                for name, v in sorted(vulns.items()):
                    sev = (v.get("severity") or "").lower()
                    level = {"critical": "high", "high": "high", "moderate": "medium"}.get(sev, "low")
                    if name in prod:
                        rep.add(level, "audit.npm", "Vulnerable npm package: " + name + " (" + sev + ")", "package-lock.json",
                                None, None, npm_fix(v))
                    else:
                        rep.add(dev_level(level), "audit.npm-dev", "Vulnerable dev-only npm package: " + name + " (" + sev + ")",
                                "package-lock.json", None, None, npm_fix(v) + " " + DEV_ONLY_FIX)
                if vulns:
                    ships = len([n for n in vulns if n in prod])
                    rep.notes.append("npm audit: %d vulnerable packages ship to users (npm audit --omit=dev), %d are dev-only."
                                     % (ships, len(vulns) - ships))
                else:
                    rep.notes.append("npm audit: no known vulnerable packages.")
            except Exception as exc:
                rep.notes.append("npm audit could not run: " + str(exc)[:120])
    elif (root / "package.json").exists():
        rep.notes.append("npm audit skipped: no package-lock.json (pnpm users: run pnpm audit --prod).")


# ---------------------------------------------------------------- ignore ---

def read_ignore_file(path, today):
    """Lines look like: rule | path glob | expires (YYYY-MM-DD) | reason. # starts a comment."""
    entries, invalid = [], []
    for i, raw in enumerate((read_text(path) or "").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = [x.strip() for x in s.split("|")]
        if len(parts) < 4 or not all(parts[:4]):
            invalid.append({"line": i, "problem": "needs 4 parts: rule | path glob | expires | reason"})
            continue
        rule, glob, expires, reason = parts[0], parts[1], parts[2], " | ".join(parts[3:])
        if rule.strip("*") == "":
            invalid.append({"line": i, "problem": "name the rule; '*' would hide every finding"})
            continue
        try:
            exp = datetime.date.fromisoformat(expires)
        except ValueError:
            invalid.append({"line": i, "problem": "expires must be a date like 2027-06-30"})
            continue
        entries.append({"line": i, "rule": rule, "glob": glob, "expires": exp, "reason": reason, "hits": 0,
                        "far": (exp - today).days > 366})
    return entries, invalid


def apply_ignores(rep, path, today):
    """Hide accepted risks until their expiry date. Expired entries stop hiding, so the risk comes back."""
    entries, invalid = read_ignore_file(path, today)
    kept, hidden, expired = [], [], {}
    for f in rep.findings:
        matches = [e for e in entries if fnmatch.fnmatchcase(f["rule"], e["rule"])
                   and fnmatch.fnmatchcase(f["file"] or "", e["glob"])]
        for e in matches:
            e["hits"] += 1
        active = [e for e in matches if e["expires"] >= today]
        if active:
            e = active[0]
            hidden.append(dict(f, ignore_line=e["line"], reason=e["reason"], expires=e["expires"].isoformat()))
        else:
            kept.append(f)
            for e in matches:
                expired[e["line"]] = e
    rep.findings = kept
    name = path.name
    for e in sorted(expired.values(), key=lambda x: x["line"]):
        rep.notes.append("%s line %d expired on %s (%s): its findings count again. Fix them, or renew the line with a new "
                         "date and reason." % (name, e["line"], e["expires"].isoformat(), e["rule"]))
    unused = [e for e in entries if not e["hits"]]
    for e in unused:
        rep.notes.append("%s line %d matches nothing (%s | %s): remove it." % (name, e["line"], e["rule"], e["glob"]))
    for e in entries:
        if e["far"] and e["hits"]:
            rep.notes.append("%s line %d expires more than a year from now: pick a nearer date so it gets reviewed."
                             % (name, e["line"]))
    for bad in invalid:
        rep.notes.append("%s line %d is ignored because it is invalid: %s." % (name, bad["line"], bad["problem"]))
    if hidden:
        rep.notes.append("%d findings are hidden by %s (listed under Accepted risks)." % (len(hidden), name))
    rep.ignore = {"file": name, "hidden": hidden, "expired": sorted(expired), "unused": [e["line"] for e in unused],
                  "invalid": [b["line"] for b in invalid]}


# ---------------------------------------------------------------- output ---

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub reads security-severity from the rule: 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
SARIF_SCORE = {"high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def render_sarif(rep):
    """SARIF 2.1.0 for GitHub code scanning. Paths are relative to the scanned folder, so scan the repo root."""
    rules, index, results = [], {}, []
    for f in rep.findings:
        rid = f["rule"]
        if rid not in index:
            index[rid] = len(rules)
            rules.append({"id": rid, "name": rid,
                          "shortDescription": {"text": f["title"].split(": ")[0]},
                          "help": {"text": f["fix"] or f["title"]},
                          "defaultConfiguration": {"level": SARIF_LEVEL[f["severity"]]},
                          "properties": {"tags": ["security"], "security-severity": SARIF_SCORE[f["severity"]],
                                         "precision": "medium"}})
        rule = rules[index[rid]]
        if float(SARIF_SCORE[f["severity"]]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = SARIF_SCORE[f["severity"]]
            rule["defaultConfiguration"]["level"] = SARIF_LEVEL[f["severity"]]
        if not f["file"]:
            continue
        msg = f["title"] + (". Fix: " + f["fix"] if f["fix"] else "")
        results.append({"ruleId": rid, "ruleIndex": index[rid], "level": SARIF_LEVEL[f["severity"]],
                        "message": {"text": msg},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": urllib.parse.quote(f["file"], safe="/"), "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": f["line"] or 1}}}],
                        "properties": {"aegis-severity": f["severity"]}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Aegis", "version": VERSION, "semanticVersion": VERSION + ".0",
                                          "informationUri": "https://github.com/Wilian1717/AEGIS", "rules": rules}},
                      "results": results}]}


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
    if rep.ignore and rep.ignore["hidden"]:
        out += ["## Accepted risks (hidden by " + rep.ignore["file"] + ")", ""]
        for f in rep.ignore["hidden"]:
            where = (f["file"] or "") + (":" + str(f["line"]) if f["line"] else "")
            out.append("- " + f["severity"].capitalize() + ": " + f["title"] + " (`" + f["rule"] + "`) in `" + where +
                       "`. Reason: " + f["reason"] + ". Until " + f["expires"] + ".")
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
    ap.add_argument("--format", choices=["md", "json", "sarif"], default="md",
                    help="sarif is for GitHub code scanning (upload it with github/codeql-action/upload-sarif)")
    ap.add_argument("--out", help="write the report to this file instead of the screen")
    ap.add_argument("--audit", action="store_true", help="also run composer audit and npm audit")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    ap.add_argument("--max-per-rule", type=int, default=15)
    ap.add_argument("--ignore-file", help="accepted risks file (default: .aegisignore in the scanned folder)")
    ap.add_argument("--no-ignore", action="store_true", help="show every finding, even accepted ones")
    args = ap.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print("Not a folder: " + str(root), file=sys.stderr)
        return 2
    rep = Report(args.max_per_rule)
    info = detect_stack(root, rep)
    tracked = git_tracked(root)

    files, sql_files, env_files = [], [], []
    skip = (LARAVEL_SKIP_PREFIXES if info["laravel"] else ()) + (WP_CORE_SKIP_PREFIXES if info.get("wp_core") else ())
    for p, rel in walk(root, skip):
        if info.get("wp_core") and "/" not in rel and re.fullmatch(r"(?:wp-(?!config\.php)[\w-]+|xmlrpc|index)\.php", rel):
            continue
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
            env_files.append((rel, text))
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
                verdict = rule.check(m, text, info) if rule.check else None
                if verdict == "skip":
                    continue
                sev, title, fix = verdict if verdict else (rule.sev, rule.title, rule.fix)
                rep.add(sev, rule.rid, title, rel, n, snippet(lines, n), fix)
        if name.endswith(".sql"):
            sql_files.append((rel, text))
        check_docker(rel, text, rep)
        check_server_conf(rel, text, rep)
        check_cors(rel, text, rep)
        check_js_structure(rel, text, info, rep)

    used_now = check_public_env(env_files, files, rep)
    check_git_history(root, tracked, used_now, rep)
    check_git_env(root, tracked, rep)
    check_public_files(root, tracked, rep)
    check_dependencies(root, info, rep)
    check_sql(sql_files, info, rep)
    check_laravel(files, info, rep)
    check_node(files, info, rep)
    check_python(root, files, info, rep)
    check_wordpress(root, files, info, rep, tracked)
    check_more(root, files, info, rep)
    check_payments(files, rep)
    check_alpine_csp(files, info, rep)
    if args.audit:
        run_audits(root, rep)

    if not args.no_ignore:
        ignore_path = Path(args.ignore_file) if args.ignore_file else root / ".aegisignore"
        if ignore_path.exists():
            apply_ignores(rep, ignore_path, datetime.date.today())
        elif args.ignore_file:
            print("Ignore file not found: " + args.ignore_file, file=sys.stderr)
            return 2
    rep.findings.sort(key=lambda f: (-RANK[f["severity"]], f["file"] or "", f["line"] or 0))
    if args.format == "json":
        payload = {"path": str(root), "stack": rep.stack, "files_scanned": rep.files_scanned,
                   "findings": rep.findings, "suppressed": rep.suppressed, "notes": rep.notes}
        if rep.ignore:
            payload["ignore"] = rep.ignore
        text = json.dumps(payload, indent=2)
    elif args.format == "sarif":
        text = json.dumps(render_sarif(rep), indent=2)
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
