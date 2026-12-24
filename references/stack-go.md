# Go web services: short notes

Short notes: read them together with the core rules in SKILL.md and the topic guides. Facts were checked on 2026-12-24 against go.dev, pkg.go.dev, the golang/go source, and gin-gonic.com.

- **Versions:** Go 1.27.5 and 1.26.12 (8 December 2026, security fixes in net/http, mime, and mime/multipart). "Each major Go release is supported until there are two newer major releases", so 1.26 and 1.27 are supported. Run `govulncheck ./...`, which "only surfaces vulnerabilities that actually affect you".
- `scripts/aegis_scan.py` checks the patterns below (rules named `go.*`). Files ending `_test.go` are skipped.

## Who can do what

- Wrap handlers in middleware that loads the user, and check ownership in each handler: `SELECT ... WHERE id = $1 AND owner_id = $2`.
- Since Go 1.22, `http.ServeMux` patterns take a method and wildcards (`mux.HandleFunc("POST /orders/{id}", h)`, read with `r.PathValue("id")`), so a GET can't reach a POST handler.
- CSRF: Go 1.25's `http.CrossOriginProtection` "implements protections against Cross-Site Request Forgery (CSRF) by rejecting non-safe cross-origin browser requests", using Fetch metadata, with no tokens. Wrap cookie-authenticated handlers in it.
- Cookies: `http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}`. Passwords: `golang.org/x/crypto/bcrypt` or Argon2id.

## Data and output

- SQL: placeholders (`$1` for Postgres, `?` for MySQL and SQLite): `db.QueryContext(ctx, "SELECT ... WHERE id = $1", id)`. With GORM, `Where("name = ?", name)`. Never `fmt.Sprintf` or `+` into a query.
- Templates: html/template "should be used instead of text/template whenever the output is HTML"; its escaping "is contextual" (HTML, JavaScript, CSS, URLs). `template.HTML(x)` and friends skip it: "Use of this type presents a security risk".
- Commands: `exec.CommandContext(ctx, "convert", path, "out.png")`. Never `exec.Command("sh", "-c", ...)` with input.
- Files: `os.Root` (Go 1.24) does "filesystem operations within a specific directory" and refuses paths outside it. At least check `filepath.IsLocal(name)` (Go 1.20) before joining a path from a request.
- Cap request bodies with `http.MaxBytesReader`.

## Server and client settings

- `http.ListenAndServe(addr, h)` builds a `Server` with no timeouts, so slow clients can hold connections open. Use `&http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: ..., WriteTimeout: ..., IdleTimeout: ...}`.
- Randomness: math/rand "should not be used for security-sensitive work". Use crypto/rand; `rand.Text()` (Go 1.24) gives at least 128 bits for tokens.
- TLS: never `InsecureSkipVerify: true`. Go's docs: "TLS is susceptible to machine-in-the-middle attacks" in that mode. Add the CA to `RootCAs` instead.
- **Gin** (v1.12.0, needs Go 1.25+): "Gin trusts all proxies by default if you don't specify a trusted proxy ... this is NOT safe." `c.ClientIP()` can then be faked, along with any rate limit keyed on it. Call `r.SetTrustedProxies([]string{"10.0.0.1"})`, or `SetTrustedProxies(nil)` with no proxy.
- Add security headers in middleware or at the proxy (`assets/nginx/`).

## Danger patterns to search for

```
db.Query(fmt.Sprintf(   .Exec("..." +   .Where(fmt.Sprintf(   .Raw(fmt.Sprintf(
"text/template" (in a web handler)   template.HTML(   template.JS(
exec.Command("sh", "-c",   filepath.Join(... r.FormValue(   http.ServeFile(... user input
http.ListenAndServe(   InsecureSkipVerify: true   math/rand (for tokens?)
gin.Default() without SetTrustedProxies
```
