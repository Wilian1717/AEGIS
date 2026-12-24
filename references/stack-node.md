# Node: Express and NestJS

Check versions in `package.json`. Facts below were checked on 2026-12-24 against nodejs.org, expressjs.com, the NestJS docs, and each package's README.

- **Node.js:** 26 is Active LTS, and 24 and 22 are Maintenance LTS (22 ends on 30 April 2027, 24 on 30 April 2028). Run an LTS line in production and keep it patched. The last security releases were 9 December 2026 (22.24.0, 24.24.0, 26.15.0) and 17 December 2026 (26.15.1, a critical `JSON.parse` fix that affects only 26). Check nodejs.org/en/blog/vulnerability for newer ones.
- **Express:** 5.x is active. 4.x gets only security fixes, until December 2027. Only the newest version of each line is supported (5.3.0 on 9 October 2026).
- **NestJS:** 12 is current (12.7.6 on 22 December 2026). Several built-ins below need 12.1 or later.

`scripts/aegis_scan.py` checks the patterns in this guide (rules named `node.*` and `nest.*`).

## Where auth checks must live

- **Express has no auth of its own**, and middleware runs in the order it is added. A route added above `app.use(requireAuth)` is public. Put private routes on a router that starts with the check, so a new route can't skip it: `const api = express.Router(); api.use(requireAuth);`.
- **NestJS: private by default.** Register the auth guard globally with `APP_GUARD`, and mark the few open routes (health check, catalog, sign-in) with `@Public()`. `@nestjs/authentication` (Nest 12) works this way: once its module is registered, every route needs a signed-in user and answers 401 to anyone else. A hand-written guard should do the same with `Reflector` and a `@Public()` decorator. Global guards run in the order they are registered, so authentication comes before authorization.
- **Guards answer "who is this", not "may they see this row".** Every handler that loads a record by ID still checks ownership: `where: { id, userId: user.id }`, never `where: { id }` alone.

## Validate input and copy fields by name

- `req.body` is whatever the client sent. Parse it with a schema (`const data = schema.parse(req.body)`) and copy only the fields users may set. `User.create(req.body)`, `{ data: req.body }`, and `Object.assign(user, req.body)` let a client set `role`, `isAdmin`, or `userId`.
- **Express 5 defaults are safer, so keep them:** `req.body` is `undefined` until a body parser runs, `req.query` uses the simple parser, and `express.urlencoded` has `extended: false`. The extended parsers turn `?a[b]=1` into nested objects, which feeds MongoDB operator injection and prototype pollution. Still coerce values: `String(req.query.q)`.
- **Nest with class-validator:** `app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }))`. Without `whitelist`, properties that have no decorator reach your handler.
- **Nest 12 with Zod, Valibot, or ArkType:** `app.useGlobalPipes(new StandardSchemaValidationPipe())` and `@Body({ schema: createOrderSchema })`. A parameter without a `schema` option passes through unchanged. In Zod, `z.object()` strips unknown keys and `z.strictObject()` rejects them.
- **Limit body size:** `express.json({ limit: '100kb' })`, and allow more only on the routes that need it.

## Databases

- **SQL:** always placeholders. `db.query('SELECT * FROM orders WHERE id = $1', [id])`. Prisma's tagged `$queryRaw` with `${id}` is parameterized and safe; `$queryRawUnsafe` with `${}` is not. Knex: `knex.raw('?', [id])`. TypeORM: `.where('order.id = :id', { id })`. Column and sort names can't be parameters, so map them through an allowlist.
- **MongoDB:** a JSON body such as `{ "password": { "$ne": null } }` is a query operator, not a password. Validate that values are strings before they reach `find()`, and never pass request objects into a query. Avoid `$where`, which runs JavaScript on the database.
- **Prototype pollution:** don't deep-merge request data into objects or config. Schemas that list their keys block `__proto__` and `constructor` by design.

## Sessions, cookies, and tokens

- **express-session:** `secret` is required. Read it from the environment; an array allows rotation (new secret first). The default cookie is `httpOnly: true, secure: false`, with no `maxAge` and no `sameSite`, so set `cookie: { secure: true, httpOnly: true, sameSite: 'lax', maxAge }` yourself. Behind a proxy, `secure` cookies also need `trust proxy` (see below). The default `MemoryStore` "is purposely not designed for a production environment": use a Redis or Postgres store. Call `req.session.regenerate()` after login.
- **CSRF:** routes that change data and use cookie auth need CSRF protection. Nest 12.1 and later: `app.enableCsrfProtection()`, which rejects cross-origin writes using the browser's `Sec-Fetch-Site` and `Origin` headers, with no tokens. Express has no built-in protection: add the same header check on POST, PUT, PATCH, and DELETE, or use a CSRF token library.
- **JWT:** pin the algorithm: `jwt.verify(token, key, { algorithms: ['HS256'] })`. Without it, jsonwebtoken picks the allowed list from the key type. Keep access tokens short-lived, and keep browser tokens in `httpOnly` cookies, not `localStorage`.
- **Passwords:** bcrypt, Argon2id, or scrypt (`@nestjs/authentication` uses scrypt with OWASP's parameters). Length rules are in `references/auth-sessions.md`.

## Headers, CORS, and errors

- **Express sets no security headers** and sends `X-Powered-By: Express`. Add `app.use(helmet())` before the routes. Helmet sets a CSP (`default-src 'self'`), HSTS for one year, `X-Frame-Options: SAMEORIGIN`, and `nosniff`, and removes `X-Powered-By`. Tune the CSP with `references/browser-defenses.md`.
- **NestJS 12.1 and later:** call `app.useSecurityHeaders()` right after `NestFactory.create()`. It uses Helmet 8's defaults on Express and Fastify, with no extra package. Older Nest: `app.use(helmet())`, or `@fastify/helmet` on Fastify.
- **CORS:** list exact origins: `cors({ origin: ['https://shop.example.com'], credentials: true })`, or in Nest `app.enableCors({ origin: [...] })`. Never `origin: true` or `'*'` together with credentials.
- **Errors:** set `NODE_ENV=production`, because Express's default error handler sends `err.stack` to the client in any other mode. Register your own error handler after all routes. It should send a generic message and log the stack. Express 5 sends rejected promises from async handlers to the error handler; on Express 4, wrap async handlers or the request hangs.

## Rate limits and proxies

- **`trust proxy` decides `req.ip`.** It is `false` by default. Behind one proxy, use `app.set('trust proxy', 1)` or the proxy's address (`'loopback'`, or a CIDR range). Never use `true`: Express then takes the left-most `X-Forwarded-For` value, which the client controls, so every request can claim a new IP and skip IP rate limits. express-rate-limit warns about this with `ERR_ERL_PERMISSIVE_TRUST_PROXY`.
- **Express:** `rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 })` on login, password reset, and OTP routes. The default store lives in one process's memory, so use a Redis store when you run more than one instance. The numbers to start from are in the default limits table in `references/api-abuse.md`.
- **NestJS:** `@nestjs/throttler` with `ThrottlerGuard` as an `APP_GUARD` (`ttl` is in milliseconds), and `@Throttle({ default: { limit: 5, ttl: 60000 } })` on sign-in. Add a second limit keyed on the email on sign-in, so password guessing spread across many IPs still hits a wall.
- **Fastify adapter on Nest 12:** pass the proxy's address or range to `trustProxy`. A number (a hop count like `1`) makes Fastify 5.12.1 and later trust no proxy at all, so every client shares the proxy's IP in your rate limits.

## Files, redirects, commands, and outbound requests

- **Uploads:** never `app.use(multer())`, since a user could then upload to any route. Add multer per route and set `limits` (`fileSize`, `files`, `fields`): multer has no file size or count limit by default. In Nest, `FileTypeValidator` checks only the start of the file, and `file.mimetype` and `file.originalname` still come from the client unless `overrideMimeType: true` is set. See `references/file-uploads.md`.
- **Serving files:** map a request value to an allowlist of names before `res.sendFile` or `res.download`. The `root` option stops `../` from escaping the folder, but every file inside `root` is still reachable. Express 5's `express.static` ignores dotfiles by default: keep it that way.
- **Redirects:** Express doesn't check the address in `res.redirect(url)`. Allow only relative paths or an allowlist of destinations.
- **Shell commands:** `execFile('convert', [input, output])` or `spawn` with an argument array and no shell. Never `exec` with a template string or `+`.
- **Outbound requests** to URLs that users supply: see `references/injection-xss-ssrf.md` for SSRF.

## Danger patterns to search for

```
req.body   (passed whole into create, update, data:, Object.assign?)
$queryRawUnsafe(   .query(`   knex.raw(`   (values in the string?)
$where   find(req.body   find(req.query   (MongoDB operators from the client?)
exec(`   execSync(   child_process   (user input in a command?)
res.sendFile(   res.download(   createReadStream(   (path from req?)
res.redirect(req.   (open redirect)
trust proxy', true   trustProxy: true   (rate limit bypass)
session({ secret: '   (secret in code?)   MemoryStore
jwt.verify(   (algorithms pinned?)   jwt.decode(   (used as if verified?)
new ValidationPipe()   @Body() body: any   (unvalidated input)
@Public()   (should this route really be open?)
err.stack   (sent in a response?)
app.use(multer   multer({ dest   (global, or no limits?)
origin: true   credentials: true   (CORS)
```
