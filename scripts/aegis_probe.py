#!/usr/bin/env python3
"""
Aegis probe: checks a running website you own for common security misconfigurations.

Read-only and polite: about 40 GET requests, one at a time, with no logins and
no attack payloads. It checks HTTPS and redirects, the TLS certificate, security
headers and CSP quality, cookie flags, CORS, debug error pages, exposed files
(/.env, /.git, logs, backups, dev dashboards), and secrets inside the site's
public JavaScript files.

Only run it against sites you own or have written permission to test. Any target
that isn't local (localhost, 127.0.0.1, *.test, *.localhost) needs --authorized.

Python 3.8+, standard library only.

Usage:
  python aegis_probe.py https://your-site.com --authorized
  python aegis_probe.py http://localhost:8000
Options: --format md|json, --out FILE, --timeout 10, --fail-on high|medium|low|none

Exit code: 1 if any finding is at or above --fail-on (default: high), 2 on usage
errors, else 0.
"""

import argparse
import base64
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
UA = "aegis-probe/2.0 (defensive self-check of the owner's site)"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
LOCAL_SUFFIXES = (".localhost", ".test", ".local", ".internal", ".lan", ".home.arpa")
SESSION_COOKIE_RX = re.compile(r"sess|sid|token|auth|jwt|laravel_session|connect\.sid|phpsessid|remember", re.I)

SECRET_PATTERNS = [
    ("Stripe live secret key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("Midtrans server key", r"\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{16,}"),
    ("Xendit secret key", r"\bxnd_(?:production|development)_[A-Za-z0-9]{20,}"),
    ("Supabase secret key", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("AI provider API key", r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}"),
]
SECRET_RX = [(t, re.compile(p)) for t, p in SECRET_PATTERNS]
JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")

# path, severity, title, check(body_text, body_bytes) -> bool, fix
EXPOSED = [
    ("/.env", "high", "The .env file is downloadable",
     lambda t, b: bool(re.search(r"^[A-Z][A-Z0-9_]*=", t, re.M)) and bool(re.search(r"KEY|SECRET|PASSWORD|DB_|APP_", t)),
     "Block dotfiles at the web server and point the web root at public/ only. Rotate every secret in the file."),
    ("/.env.production", "high", "A production env file is downloadable",
     lambda t, b: bool(re.search(r"^[A-Z][A-Z0-9_]*=", t, re.M)), "Remove it from the web root and rotate its secrets."),
    ("/.env.backup", "high", "An env backup is downloadable",
     lambda t, b: bool(re.search(r"^[A-Z][A-Z0-9_]*=", t, re.M)), "Remove it from the web root and rotate its secrets."),
    ("/.git/HEAD", "high", "The .git folder is downloadable",
     lambda t, b: t.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}\s*", t)),
     "Block /.git at the web server, or deploy without the .git folder. Your full source code is exposed."),
    ("/.git/config", "high", "The .git config is downloadable", lambda t, b: "[core]" in t,
     "Block /.git at the web server, or deploy without the .git folder."),
    ("/storage/logs/laravel.log", "high", "The Laravel log is downloadable",
     lambda t, b: bool(re.search(r"\b(?:local|production|staging)\.(?:ERROR|WARNING|INFO|DEBUG)", t)),
     "Point the web root at public/ only; logs often contain tokens and personal data."),
    ("/phpinfo.php", "high", "A phpinfo() page is public", lambda t, b: "phpinfo()" in t or "PHP Version" in t,
     "Delete it; it shows server paths, versions, and environment variables."),
    ("/info.php", "high", "A phpinfo() page is public", lambda t, b: "phpinfo()" in t or "PHP Version" in t,
     "Delete it; it shows server paths, versions, and environment variables."),
    ("/backup.sql", "high", "A database dump is downloadable", lambda t, b: bool(re.search(r"CREATE TABLE|INSERT INTO", t, re.I)),
     "Remove backups from the web root and keep them encrypted off the server."),
    ("/dump.sql", "high", "A database dump is downloadable", lambda t, b: bool(re.search(r"CREATE TABLE|INSERT INTO", t, re.I)),
     "Remove backups from the web root and keep them encrypted off the server."),
    ("/database.sql", "high", "A database dump is downloadable", lambda t, b: bool(re.search(r"CREATE TABLE|INSERT INTO", t, re.I)),
     "Remove backups from the web root and keep them encrypted off the server."),
    ("/backup.zip", "high", "A backup archive is downloadable", lambda t, b: b.startswith(b"PK\x03\x04"),
     "Remove backups from the web root and keep them encrypted off the server."),
    ("/telescope", "high", "Laravel Telescope is public", lambda t, b: "telescope" in t.lower() and "<html" in t.lower(),
     "Gate Telescope with the viewTelescope gate, or don't install it in production."),
    ("/horizon", "medium", "Laravel Horizon is public", lambda t, b: "horizon" in t.lower() and "<html" in t.lower(),
     "Gate Horizon with the viewHorizon gate."),
    ("/_debugbar/assets/javascript", "high", "Laravel Debugbar is enabled", lambda t, b: "PhpDebugBar" in t,
     "Turn Debugbar off in production (APP_DEBUG=false, and install it only as a dev dependency)."),
    ("/_ignition/health-check", "high", "Laravel Ignition debug endpoint is reachable",
     lambda t, b: "can_execute_commands" in t, "Set APP_DEBUG=false in production and keep Ignition out of production installs."),
    ("/adminer.php", "high", "Adminer database tool is public", lambda t, b: "adminer" in t.lower(),
     "Delete it from the server; manage the database over SSH or a VPN."),
    ("/phpmyadmin/", "medium", "phpMyAdmin login is public", lambda t, b: "phpmyadmin" in t.lower(),
     "Restrict it to a VPN or IP allowlist, or remove it."),
    ("/server-status", "medium", "Apache server-status page is public", lambda t, b: "Apache Server Status" in t,
     "Restrict mod_status to localhost."),
    ("/composer.lock", "medium", "composer.lock is downloadable (exact package versions)", lambda t, b: '"packages"' in t,
     "Point the web root at public/ only."),
    ("/composer.json", "low", "composer.json is downloadable", lambda t, b: '"require"' in t,
     "Point the web root at public/ only."),
    ("/package.json", "low", "package.json is downloadable", lambda t, b: '"dependencies"' in t or '"scripts"' in t,
     "Don't serve the project root; serve only the built public files."),
    ("/.DS_Store", "low", ".DS_Store file is downloadable (lists folder contents)", lambda t, b: b[4:8] == b"Bud1",
     "Delete it and block dotfiles at the web server."),
]
DEBUG_SIGNS = [r"Whoops!? There was an error", r"Stack trace:", r"Illuminate\\", r"Symfony\\Component\\",
               r"Traceback \(most recent call last\)", r"SQLSTATE\[", r"at Object\.<anonymous>",
               r"Ignition", r"\bxdebug\b"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Probe:
    def __init__(self, timeout, delay=0.15):
        self.timeout = timeout
        self.delay = delay
        self.requests = 0
        self.findings = []
        self.passed = []
        ctx = ssl.create_default_context()
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ctx))

    def add(self, sev, rule, title, detail=None, fix=None):
        self.findings.append({"severity": sev, "rule": rule, "title": title, "detail": detail, "fix": fix})

    def ok(self, text):
        self.passed.append(text)

    def get(self, url, headers=None, max_bytes=65536):
        if self.requests:
            time.sleep(self.delay)
        self.requests += 1
        h = {"User-Agent": UA, "Accept": "*/*"}
        h.update(headers or {})
        req = urllib.request.Request(url, headers=h, method="GET")
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            body = resp.read(max_bytes)
            return {"status": resp.status, "headers": resp.headers, "body": body, "url": url, "error": None}
        except urllib.error.HTTPError as e:
            try:
                body = e.read(max_bytes)
            except Exception:
                body = b""
            return {"status": e.code, "headers": e.headers, "body": body, "url": url, "error": None}
        except Exception as e:
            return {"status": None, "headers": None, "body": b"", "url": url, "error": str(e)}

    def follow(self, url, headers=None, max_bytes=262144):
        chain = []
        for _ in range(6):
            r = self.get(url, headers, max_bytes)
            chain.append((url, r["status"]))
            if r["status"] in (301, 302, 303, 307, 308) and r["headers"] and r["headers"].get("Location"):
                url = urllib.parse.urljoin(url, r["headers"]["Location"])
                continue
            return r, chain
        return r, chain


def text_of(body):
    return body.decode("utf-8", "replace")


def is_local(host):
    host = (host or "").lower().strip("[]")
    return host in LOCAL_HOSTS or host.endswith(LOCAL_SUFFIXES) or host.startswith("127.")


def jwt_role(payload_b64):
    try:
        pad = "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", "replace"))
        return data.get("role") if isinstance(data, dict) else None
    except Exception:
        return None


def parse_csp(value):
    out = {}
    for part in value.split(";"):
        bits = part.strip().split()
        if bits:
            out[bits[0].lower()] = [b for b in bits[1:]]
    return out


def check_tls(p, host, port):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=p.timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
        days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        if days < 0:
            p.add("high", "tls.expired", "TLS certificate has expired", cert["notAfter"], "Renew it and turn on automatic renewal.")
        elif days < 14:
            p.add("medium", "tls.expiring", "TLS certificate expires in %d days" % days, cert["notAfter"],
                  "Renew it now and check that automatic renewal works.")
        else:
            p.ok("TLS certificate valid for %d more days" % days)
        if version in ("TLSv1", "TLSv1.1"):
            p.add("medium", "tls.old", "Old TLS version negotiated: " + version, None, "Allow only TLS 1.2 and 1.3.")
        else:
            p.ok("TLS version " + str(version))
    except ssl.SSLCertVerificationError as e:
        p.add("high", "tls.invalid", "TLS certificate is not valid", str(e)[:160],
              "Install a valid certificate (Let's Encrypt or your CDN) that covers this hostname.")
    except Exception as e:
        p.add("info", "tls.unchecked", "Could not check the TLS certificate", str(e)[:160], None)


def check_headers(p, r, https):
    h = r["headers"]
    hsts = h.get("Strict-Transport-Security")
    if https:
        if not hsts:
            p.add("medium", "hdr.hsts", "Missing Strict-Transport-Security (HSTS)", None,
                  "Send Strict-Transport-Security: max-age=31536000; includeSubDomains")
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15552000:
                p.add("low", "hdr.hsts-short", "HSTS max-age is shorter than 180 days", hsts, "Use max-age=31536000.")
            else:
                p.ok("HSTS present: " + hsts)
    csp = h.get("Content-Security-Policy")
    csp_ro = h.get("Content-Security-Policy-Report-Only")
    if not csp:
        if csp_ro:
            p.add("low", "hdr.csp-report-only", "CSP is in report-only mode", csp_ro[:160],
                  "Once reports are clean, send it as Content-Security-Policy.")
        else:
            p.add("medium", "hdr.csp", "Missing Content-Security-Policy", None,
                  "Start with a report-only CSP, then enforce it (see browser-defenses.md).")
    else:
        d = parse_csp(csp)
        script = d.get("script-src", d.get("default-src", []))
        has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        problems = []
        if "'unsafe-inline'" in script and not has_nonce:
            problems.append("'unsafe-inline' in script-src")
        if "'unsafe-eval'" in script:
            problems.append("'unsafe-eval' in script-src")
        if any(s in ("*", "https:", "http:", "data:") for s in script):
            problems.append("a wildcard or scheme source in script-src")
        if not script:
            problems.append("no script-src or default-src")
        if problems:
            p.add("medium", "hdr.csp-weak", "CSP allows risky script sources: " + ", ".join(problems), csp[:160],
                  "Use nonces or hashes and drop unsafe-inline, unsafe-eval, and wildcards.")
        else:
            p.ok("CSP present without obvious script holes")
        if "frame-ancestors" in d:
            p.ok("Frame protection via CSP frame-ancestors")
    if not (h.get("X-Frame-Options") or (csp and "frame-ancestors" in csp)):
        p.add("medium", "hdr.frame", "No clickjacking protection", None,
              "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.")
    elif h.get("X-Frame-Options"):
        p.ok("X-Frame-Options: " + h.get("X-Frame-Options"))
    for name, want, sev in (("X-Content-Type-Options", "nosniff", "low"), ("Referrer-Policy", None, "low"),
                            ("Permissions-Policy", None, "low"), ("Cross-Origin-Opener-Policy", None, "info")):
        val = h.get(name)
        if not val or (want and want not in val.lower()):
            p.add(sev, "hdr." + name.lower(), "Missing " + name, None, "Send " + name + " (see browser-defenses.md).")
        else:
            p.ok(name + ": " + val)
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        val = h.get(name)
        if val and re.search(r"\d", val):
            p.add("low", "hdr.version", name + " header reveals a version: " + val, None,
                  "Hide versions (expose_php = Off, server_tokens off, poweredByHeader: false).")


def check_cookies(p, r, https):
    cookies = r["headers"].get_all("Set-Cookie") or []
    for raw in cookies:
        parts = [x.strip() for x in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {x.split("=", 1)[0].lower() for x in parts[1:]}
        issues = []
        if https and "secure" not in attrs:
            issues.append("no Secure")
        if SESSION_COOKIE_RX.search(name) and "httponly" not in attrs and name.upper() != "XSRF-TOKEN":
            issues.append("no HttpOnly")
        if "samesite" not in attrs:
            issues.append("no SameSite")
        if issues:
            sev = "medium" if ("no HttpOnly" in issues or "no Secure" in issues) and SESSION_COOKIE_RX.search(name) else "low"
            p.add(sev, "cookie.flags", "Cookie " + name + ": " + ", ".join(issues), None,
                  "Set Secure, HttpOnly (for session cookies), and SameSite=Lax.")
        else:
            p.ok("Cookie " + name + " has Secure/HttpOnly/SameSite as needed")


def check_cors(p, base):
    origin = "https://aegis-probe-origin.example"
    r = p.get(base, {"Origin": origin}, 4096)
    if not r["headers"]:
        return
    acao = r["headers"].get("Access-Control-Allow-Origin")
    acac = (r["headers"].get("Access-Control-Allow-Credentials") or "").lower() == "true"
    if acao == origin and acac:
        p.add("high", "cors.reflect-credentials", "CORS reflects any origin and allows credentials", None,
              "Allowlist exact origins. Any website can currently read logged-in users' responses.")
    elif acao == origin:
        p.add("low", "cors.reflect", "CORS reflects any origin", None, "Allowlist exact origins.")
    elif acao == "*" and acac:
        p.add("medium", "cors.wildcard-credentials", "CORS sends * together with credentials", None,
              "Remove one of them; allowlist exact origins when credentials are needed.")
    else:
        p.ok("CORS does not trust a random origin")


def check_exposed(p, base):
    rand = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    nf = p.get(urllib.parse.urljoin(base, "/aegis-not-found-" + rand), max_bytes=65536)
    nf_text = text_of(nf["body"])
    leaks = [s for s in DEBUG_SIGNS if re.search(s, nf_text)]
    if leaks:
        p.add("high", "debug.error-page", "Error pages show debug details", "matched: " + ", ".join(leaks[:3]),
              "Turn debug mode off in production (APP_DEBUG=false, NODE_ENV=production) and use plain error pages.")
    elif nf["status"]:
        p.ok("Not-found page shows no debug details (status %s)" % nf["status"])
    found = 0
    for path, sev, title, test, fix in EXPOSED:
        r = p.get(urllib.parse.urljoin(base, path), {"Range": "bytes=0-16383"}, 16384)
        if r["status"] in (200, 206) and r["body"] and test(text_of(r["body"]), r["body"]):
            p.add(sev, "exposed" + path.replace("/", ".").rstrip("."), title, path, fix)
            found += 1
    if not found:
        p.ok("None of %d sensitive paths are exposed" % len(EXPOSED))
    st = p.get(urllib.parse.urljoin(base, "/.well-known/security.txt"), max_bytes=8192)
    if st["status"] == 200 and "contact:" in text_of(st["body"]).lower():
        p.ok("security.txt published")
    else:
        p.add("info", "disclosure.security-txt", "No /.well-known/security.txt", None,
              "Publish one so researchers know how to report bugs (assets/security.txt, Level 4).")


def check_scripts(p, base, html):
    host = urllib.parse.urlparse(base).hostname
    srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.I)
    seen, total, hits = [], 0, 0
    for src in srcs:
        url = urllib.parse.urljoin(base, src)
        if urllib.parse.urlparse(url).hostname != host or url in seen:
            continue
        seen.append(url)
        if len(seen) > 15 or total > 4_000_000:
            break
        r = p.get(url, max_bytes=1_500_000)
        if r["status"] != 200:
            continue
        body = text_of(r["body"])
        total += len(body)
        path = urllib.parse.urlparse(url).path
        for title, rx in SECRET_RX:
            if rx.search(body):
                p.add("high", "bundle.secret", title + " inside a public JavaScript file", path,
                      "Remove it from client code, keep it in a server-only variable, and rotate it now.")
                hits += 1
        for m in JWT_RX.finditer(body):
            if jwt_role(m.group(1)) == "service_role":
                p.add("high", "bundle.service-role", "Supabase service_role key inside a public JavaScript file", path,
                      "It bypasses RLS for anyone. Rotate it now and use it only in server code.")
                hits += 1
                break
        sm = re.search(r"sourceMappingURL=([^\s'\"*]+\.map)", body)
        if sm:
            mr = p.get(urllib.parse.urljoin(url, sm.group(1)), {"Range": "bytes=0-1023"}, 1024)
            if mr["status"] in (200, 206):
                p.add("low", "bundle.sourcemap", "Source maps are public", path,
                      "Don't upload .map files to production (or restrict them), so your source code isn't readable.")
    if seen and not hits:
        p.ok("No secrets found in %d public JavaScript files" % len(seen))


def run(url, timeout):
    p = Probe(timeout)
    parsed = urllib.parse.urlparse(url)
    https = parsed.scheme == "https"
    local = is_local(parsed.hostname)
    r, chain = p.follow(url)
    if r["error"] or not r["status"]:
        p.add("high", "reach", "Site could not be reached", r["error"], "Check the URL and that the site is running.")
        return p, url
    final = chain[-1][0]
    fparsed = urllib.parse.urlparse(final)
    https = fparsed.scheme == "https"
    if not https and not local:
        p.add("high", "https.none", "Site is served over plain HTTP", final,
              "Serve it over HTTPS with a valid certificate and redirect HTTP to HTTPS.")
    if https:
        check_tls(p, fparsed.hostname, fparsed.port or 443)
        if not local:
            hr, hchain = p.follow("http://" + fparsed.netloc + "/")
            if hchain and hchain[0][1] in (301, 302, 307, 308) and hchain[-1][0].startswith("https://"):
                p.ok("HTTP redirects to HTTPS")
            elif hr["status"]:
                p.add("medium", "https.no-redirect", "HTTP does not redirect to HTTPS", "http://" + fparsed.netloc + "/",
                      "Redirect all HTTP requests to HTTPS with a 301.")
    if any(s in (301, 302, 307, 308) for _, s in chain) and len(chain) > 3:
        p.add("low", "redirect.chain", "Long redirect chain (%d hops)" % (len(chain) - 1), None, "Redirect in one hop.")
    if r["headers"]:
        check_headers(p, r, https)
        check_cookies(p, r, https)
    base = final
    check_cors(p, base)
    check_exposed(p, base)
    ctype = (r["headers"].get("Content-Type") or "") if r["headers"] else ""
    body = text_of(r["body"])
    if "html" in ctype.lower() or "<html" in body[:2000].lower():
        if https and re.search(r"(?:src|href)=[\"']http://", body):
            p.add("low", "mixed-content", "Page loads some resources over plain HTTP", None, "Load everything over https://.")
        check_scripts(p, base, body)
    return p, final


def render_md(url, final, p):
    out = ["# Aegis probe report", "", "Target: `" + url + "`" + ("  \nFinal URL: `" + final + "`" if final != url else ""),
           "", "Requests made: " + str(p.requests), ""]
    counts = {s: sum(1 for f in p.findings if f["severity"] == s) for s in RANK}
    out += ["| Severity | Findings |", "|---|---|"]
    for s in ("high", "medium", "low", "info"):
        out.append("| " + s.capitalize() + " | " + str(counts[s]) + " |")
    out.append("")
    for s in ("high", "medium", "low", "info"):
        group = [f for f in p.findings if f["severity"] == s]
        if not group:
            continue
        out += ["## " + s.capitalize(), ""]
        for i, f in enumerate(group, 1):
            out.append(str(i) + ". **" + f["title"] + "** (`" + f["rule"] + "`)")
            if f["detail"]:
                out.append("   - Detail: `" + str(f["detail"]).replace("`", "'") + "`")
            if f["fix"]:
                out.append("   - Fix: " + f["fix"])
        out.append("")
    if p.passed:
        out += ["## Passed", ""] + ["- " + x for x in p.passed] + [""]
    out += ["## What this probe can't see", "",
            "- Anything behind a login, business logic, and server-side code paths.",
            "- It only reads public responses. Run aegis_scan.py on the code as well."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Aegis live check for a website you own.")
    ap.add_argument("url")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you own this site or have written permission to test it")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    args = ap.parse_args()

    url = args.url if "://" in args.url else "https://" + args.url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print("Give a full URL, for example https://your-site.com", file=sys.stderr)
        return 2
    if not is_local(parsed.hostname) and not args.authorized:
        print("Aegis probe only checks sites you own or have written permission to test.\n"
              "If " + parsed.hostname + " is yours, run again with --authorized.", file=sys.stderr)
        return 2
    p, final = run(url, args.timeout)
    p.findings.sort(key=lambda f: -RANK[f["severity"]])
    if args.format == "json":
        text = json.dumps({"target": url, "final_url": final, "requests": p.requests,
                           "findings": p.findings, "passed": p.passed}, indent=2)
    else:
        text = render_md(url, final, p)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("Report written to " + args.out)
    else:
        sys.stdout.write(text if sys.stdout.encoding and sys.stdout.encoding.lower().startswith("utf")
                         else text.encode("ascii", "replace").decode("ascii"))
    if args.fail_on == "none":
        return 0
    return 1 if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in p.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
