"""Two local test sites for the Aegis probe: misconfigured on port 8801, hardened on port 8802.

Run from the repo root:  python tests/probe_server.py   (stop it with Ctrl+C)
"""
import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


HEADER = b64url({"alg": "HS256", "typ": "JWT"})
SERVICE_JWT = HEADER + "." + b64url({"role": "service_role"}) + ".AEGISFAKESIGNATURE1234"
ANON_JWT = HEADER + "." + b64url({"role": "anon"}) + ".AEGISFAKESIGNATURE5678"


class Vuln(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("X-Powered-By", "PHP/8.1.2")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            self.send(200, "<html><head><meta name=\"generator\" content=\"WordPress 7.1.4\"></head>"
                      "<body>Shop<script src=\"/build/app.js\"></script></body></html>",
                      extra=[("Set-Cookie", "laravel_session=abc; path=/"), ("Set-Cookie", "XSRF-TOKEN=xyz; path=/")])
        elif p == "/build/app.js":
            self.send(200, "const k='" + SERVICE_JWT + "';\n//# sourceMappingURL=app.js.map\n", "application/javascript")
        elif p == "/build/app.js.map":
            self.send(200, '{"version":3}', "application/json")
        elif p == "/.env":
            self.send(200, "APP_KEY=base64:abc\nDB_PASSWORD=secret\n", "text/plain")
        elif p == "/.git/HEAD":
            self.send(200, "ref: refs/heads/main\n", "text/plain")
        elif p == "/telescope":
            self.send(200, "<html><title>Laravel Telescope</title></html>")
        elif p == "/wp-content/debug.log":
            self.send(200, "[01-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined array key \"email\" in /var/www/shop.php\n",
                      "text/plain")
        elif p == "/wp-json/wp/v2/users":
            self.send(200, '[{"id":1,"name":"Shop Admin","slug":"shopadmin"}]', "application/json")
        elif p == "/xmlrpc.php":
            self.send(405, "XML-RPC server accepts POST requests only.", "text/plain")
        elif p == "/_ignition/health-check":
            self.send(200, '{"can_execute_commands":true}', "application/json")
        else:
            self.send(404, "<h1>Whoops! There was an error.</h1><pre>Stack trace: Illuminate\\Foundation\\Http</pre>")

    # A fake Supabase REST API for the anonymous row-count check (probe --supabase-url).
    # expenses leaks 42 rows, profiles shows 0, admin_config refuses anon, anything else is missing.
    TABLES = {"expenses": (206, "0-24/42"), "profiles": (200, "*/0"), "admin_config": (401, None)}

    def do_HEAD(self):
        path = self.path.split("?")[0]
        if not path.startswith("/rest/v1/") or not self.headers.get("apikey"):
            self.send_response(401)
            self.end_headers()
            return
        status, crange = self.TABLES.get(path[len("/rest/v1/"):], (404, None))
        self.send_response(status)
        if crange and "count=exact" in (self.headers.get("Prefer") or ""):
            self.send_header("Content-Range", crange)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Secure(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'nonce-r4nd0m' 'strict-dynamic'; "
                                                    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Via", "1.1 aegis-test-proxy")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            self.send(200, "<html><body>Shop<script nonce=\"r4nd0m\" src=\"/app.js\"></script></body></html>",
                      extra=[("Set-Cookie", "__Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")])
        elif p == "/app.js":
            self.send(200, "const anon='" + ANON_JWT + "';", "application/javascript")
        elif p == "/.well-known/security.txt":
            self.send(200, "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\n", "text/plain")
        else:
            self.send(404, "<h1>Not found</h1>")


def start(vuln_port=8801, secure_port=8802):
    """Serve both test sites from background threads and return the servers.
    run_tests.py calls this directly; stop them with server.shutdown() and server.server_close()."""
    servers = [ThreadingHTTPServer(("127.0.0.1", vuln_port), Vuln), ThreadingHTTPServer(("127.0.0.1", secure_port), Secure)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


if __name__ == "__main__":
    # Optional ports: python tests/probe_server.py 9001 9002
    vuln_port, secure_port = (int(a) for a in sys.argv[1:3]) if len(sys.argv) >= 3 else (8801, 8802)
    start(vuln_port, secure_port)
    print("test servers on %d (misconfigured) and %d (hardened)" % (vuln_port, secure_port), flush=True)
    threading.Event().wait()
