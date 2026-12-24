# Python: Django, FastAPI, and Flask

Check versions in `requirements.txt` or `pyproject.toml`. Facts below were checked on 2026-12-24 against docs.djangoproject.com, fastapi.tiangolo.com, flask.palletsprojects.com, docs.python.org, and the projects' GitHub sources.

- **Python:** 3.15 and 3.14 get bug fixes. 3.13, 3.12, and 3.11 get only security fixes (until October 2029, 2028, and 2027). 3.10 reached end of life on 1 October 2026.
- **Django:** 6.1 is current (6.1.4). 6.0 gets only security fixes until April 2027. 5.2 is the LTS, with security fixes until April 2028. 4.2 LTS ended on 7 April 2026. The last security release was 2 December 2026 (6.1.4, 6.0.11, 5.2.20, fixing 7 issues). `scripts/aegis_scan.py` flags a pinned Django below these.
- **FastAPI** 0.168.4 (21 December 2026). **Flask** 3.1.3 (19 February 2026, a security fix release). **SQLAlchemy** 2.1.10. **Django REST Framework** 3.18.3.

`scripts/aegis_scan.py` checks the patterns in this guide (rules named `py.*`).

## Where auth checks must live

- **Django:** make views private by default. Add `django.contrib.auth.middleware.LoginRequiredMiddleware` after `AuthenticationMiddleware`, and mark the few open views with `@login_not_required`. Without it, every view needs `@login_required` or `LoginRequiredMixin`, and one forgotten decorator makes a page public.
- **Django REST Framework:** if `DEFAULT_PERMISSION_CLASSES` isn't set, it "defaults to allowing unrestricted access" (`AllowAny`). Set it to `IsAuthenticated` in `REST_FRAMEWORK` and open single views on purpose.
- **FastAPI:** put the auth dependency on the router, so every route in it runs the check first: `APIRouter(dependencies=[Depends(get_current_user)])`. Router dependencies run before the route's own.
- **Flask:** there is no built-in auth. Use Flask-Login's `@login_required`, or a `before_request` check on a blueprint that holds the private routes.
- **Ownership:** a login check is not enough. Load records through the user: `get_object_or_404(Order, pk=pk, user=request.user)`, or `where(Order.user_id == user.id)`.

## Validate input and control output

- Validate with what the framework gives you: Django forms, DRF serializers, Pydantic models in FastAPI. List fields explicitly. Django warns that `fields = "__all__"` "can easily lead to security problems", such as exposing fields added later.
- Never pass the whole request into a model: `Model.objects.create(**request.POST)`, `Order(**await request.json())`. That lets a client set `is_staff`, `role`, or `user_id`.
- **FastAPI output:** set `response_model` to a model without secrets. FastAPI "will take care of filtering out all the data that is not declared in the output model", so a `UserOut` without `password` never leaks the hash.
- **Flask** has no form validation layer of its own; use Flask-WTF, marshmallow, or Pydantic.
- **Size limits:** Flask's `MAX_CONTENT_LENGTH` is `None` (no limit), so set it. Django's `DATA_UPLOAD_MAX_MEMORY_SIZE` is 2.5 MB, but file uploads are not limited by it: limit them in the view or the web server.

## Databases

- The ORM escapes values. Raw SQL is where injection happens.
- **Django:** `Model.objects.raw("SELECT ... WHERE last_name = %s", [lname])` and `cursor.execute("... WHERE baz = %s", [baz])`. "Do not use string formatting on raw queries or quote placeholders in your SQL strings!" Take the same care with `extra()` and `RawSQL`.
- **SQLAlchemy:** `text("SELECT * FROM orders WHERE id = :id")` with `{"id": order_id}`. Never an f-string, `%`, `.format()`, or `+` with a value.
- Column and sort names can't be parameters. Pick whole fixed queries or names from an allowlist dict.

## Templates and XSS

- **Django** escapes every variable. `|safe`, `mark_safe()`, and `{% autoescape off %}` switch that off. Build HTML with `format_html()`, and "NEVER mark safe the result of a strip_tags call without escaping it first."
- **Jinja:** an `Environment()` you create yourself escapes nothing (`autoescape` defaults to `False`). Use `autoescape=select_autoescape()`. Flask configures Jinja "to automatically escape all values unless explicitly told otherwise", but never call `Markup()` on user data.
- HTML from users (rich text, comments): clean it on the server with nh3 or bleach before storing it, and print it escaped everywhere else.
- **Uploaded files:** Django's docs say no framework-level check makes uploaded content safe. Serve uploads from a separate domain (a subdomain is not enough), or with `Content-Disposition: attachment`. More in `references/file-uploads.md`.

## Settings, secrets, and headers

- **Debug off in production.** Django's debug page "leaks lots of information about your project: excerpts of your source code, local variables, settings". Flask's debugger "allows executing arbitrary Python code from the browser". Never run Flask's development server or `app.run(debug=True)` in production.
- **Secret key:** a long random value from the environment, never in the code. Django's `startproject` key starts with `django-insecure-`: replace it. `SECRET_KEY_FALLBACKS` lets you rotate it without logging everyone out.
- **Allowed hosts:** Django's `ALLOWED_HOSTS` must list your domains. With a wildcard, "you must perform your own validation of the Host HTTP header". Flask: set `TRUSTED_HOSTS`. FastAPI: `TrustedHostMiddleware`.
- **Django deployment settings**, all `False` or `0` by default: `SECURE_SSL_REDIRECT`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, and `SECURE_HSTS_SECONDS` (start small, since a wrong HSTS setting is hard to undo). Keep `SecurityMiddleware` in `MIDDLEWARE`, and run `python manage.py check --deploy` against the production settings.
- **Flask cookies:** `SESSION_COOKIE_SECURE` is `False` and `SESSION_COOKIE_SAMESITE` is `None` by default. Set them to `True` and `"Lax"`.
- **CSP:** Django 6.0 and later has it built in: `django.middleware.csp.ContentSecurityPolicyMiddleware` with the `SECURE_CSP` setting (and `SECURE_CSP_REPORT_ONLY` to test first). Django 6.1 adds the `csp_nonce_attr` template tag. For Flask and FastAPI, set the headers in a small middleware. Policies are in `references/browser-defenses.md`.

## CSRF and CORS

- **Django** checks CSRF on every POST. Use `@csrf_exempt` only for webhooks that check a signature. `CSRF_TRUSTED_ORIGINS` entries include the scheme: `https://shop.example.com`.
- **Flask** has no CSRF protection of its own: add one (Flask-WTF's `CSRFProtect`) for any form a logged-in browser posts. **FastAPI** with cookie sessions needs the same; with `Authorization` header tokens it doesn't.
- **CORS (FastAPI):** "None of `allow_origins`, `allow_methods` and `allow_headers` can be set to `['*']` if `allow_credentials` is set to `True`." List exact origins. With django-cors-headers, use `CORS_ALLOWED_ORIGINS`, never `CORS_ALLOW_ALL_ORIGINS = True` with credentials.

## Proxies and rate limits

- **Django:** set `SECURE_PROXY_SSL_HEADER` only if your proxy strips `X-Forwarded-Proto` from every incoming request. Otherwise a client can claim HTTPS. Django's docs: "Modifying this setting can compromise your site's security."
- **Uvicorn** trusts proxy headers only from `--forwarded-allow-ips`, which defaults to `127.0.0.1` and `::1`. `"*"` "means trust everything": any client can then fake its IP and skip IP rate limits. Use the proxy's address.
- **Flask:** `ProxyFix(app.wsgi_app, x_for=1, x_proto=1)` with the real number of proxies. Flask warns: "It can be a security issue if you get this configuration wrong."
- **Rate limits:** "Django does not throttle requests to authenticate users." Add django-axes or django-ratelimit (DRF has throttling for APIs), slowapi for FastAPI, or Flask-Limiter. The starting numbers are in `references/api-abuse.md`.

## Passwords and tokens

- **Django** hashes with PBKDF2 by default. Argon2 is recommended: install `django[argon2]` and list `Argon2PasswordHasher` first in `PASSWORD_HASHERS`. The password validators are off unless `AUTH_PASSWORD_VALIDATORS` is set (`startproject` sets it). Raise `MinimumLengthValidator` to 15 for password-only accounts (see `references/auth-sessions.md`).
- **FastAPI's tutorial** uses pwdlib with Argon2 and PyJWT. It hashes a dummy password for unknown users, so response times don't reveal which usernames exist.
- **JWT:** `jwt.decode(token, key, algorithms=["HS256"])`. Never `options={"verify_signature": False}`.
- **Random values:** use `secrets` (`secrets.token_urlsafe()`). The `random` module "should not be used for security purposes".

## Dangerous functions

- **pickle:** "The pickle module is not secure. Only unpickle data you trust." It can run code. Never unpickle uploads, cookies, or cache entries others can write.
- **YAML:** `yaml.safe_load()`. Never `yaml.load(..., Loader=yaml.Loader)` or `yaml.unsafe_load()` on outside data.
- **Shell:** `subprocess.run(["convert", path, "out.png"], check=True)`, a list without `shell=True`. With `shell=True`, quoting every value is your job.
- **eval and exec:** remove them. Use `json.loads()` or `ast.literal_eval()` for data.
- **tar archives:** `tar.extractall(dest, filter="data")`. Python 3.14 made `data` the default; 3.13 and older trust every path and link in the archive.
- **requests:** `verify=True` is the default, so never set `verify=False`. Requests "do not time out unless a timeout value is set explicitly", so always pass `timeout=`.
- **XML:** Expat older than 2.7.2 is open to billion laughs and similar attacks (check `pyexpat.EXPAT_VERSION`). See the XML security section of the Python docs before parsing untrusted XML.
- **Files:** `send_from_directory(folder, name)` in Flask uses `safe_join()` so a request can't escape the folder. Never `send_file()` with a path from the user. `secure_filename()` can return an empty string, so handle that.

## Danger patterns to search for

```
DEBUG = True   app.run(debug=True   (in production settings?)
SECRET_KEY = "   secret_key = "   django-insecure-
ALLOWED_HOSTS = ["*"]   CORS_ALLOW_ALL_ORIGINS   allow_origins=["*"]
.raw(f"   .execute(f"   text(f"   % request   .format(   (SQL built from values?)
**request.POST   **request.data   **await request.json()   fields = "__all__"
|safe   mark_safe(   Markup(   {% autoescape off %}   Environment(
@csrf_exempt   SECURE_PROXY_SSL_HEADER   --forwarded-allow-ips="*"   ProxyFix(
pickle.loads(   yaml.load(   eval(   exec(   shell=True   os.system(
verify=False   verify_signature   random.   (used for tokens?)
send_file(request.   open(... request.   redirect(request.   extractall(
DEFAULT_PERMISSION_CLASSES   (missing in a DRF project?)
```
