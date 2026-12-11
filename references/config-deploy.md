# Configuration, secrets, and deployment

## Secrets

- Keep secrets in environment variables or a secret manager, never in code. `.env` is in `.gitignore`; commit a `.env.example` with fake values.
- If a secret was ever committed or posted anywhere public, rotate it. Removing it from git history doesn't help once it has been pushed. Scan with gitleaks or trufflehog, and turn on GitHub secret scanning and push protection.
- Anything in the browser bundle is public, including Next.js `NEXT_PUBLIC_*` and Vite `VITE_*` variables. Only publishable keys belong there (the Supabase anon or publishable key, payment client keys). Server keys never do: the Supabase service_role or secret key, payment server keys, SMTP passwords, database URLs, `APP_KEY`.
- Use separate keys for development, staging, and production.
- Make `.env` readable only by the app's user.

## Production settings

- Turn debug off: Laravel `APP_ENV=production` and `APP_DEBUG=false`, Node `NODE_ENV=production`. Debug pages leak environment variables, code, and queries.
- Show custom error pages, never stack traces.
- Point the web root only at the public folder (Laravel's `public/`). On cPanel or shared hosting, keep the project outside `public_html` and expose only `public/`.
- Make sure `/.env`, `/.git/`, `/storage/logs/`, `/vendor/`, `composer.json`, and backup files (`.zip`, `.sql`, `.bak`) return 404 or 403. Test it with a browser or curl.
- Turn off directory listing.
- Remove developer tools from production or lock them behind auth: phpinfo pages, Debugbar, Telescope, Adminer, phpMyAdmin, test routes, and seeders that create default admin accounts.
- No default credentials anywhere (admin/admin, demo accounts).

## HTTPS

- HTTPS everywhere, with automatic certificate renewal (Let's Encrypt or Cloudflare). Redirect HTTP to HTTPS and send HSTS.
- With Cloudflare in front, use "Full (strict)" mode and a valid certificate on the origin. "Flexible" mode leaves the connection to your server unencrypted.

## Databases, caches, and backups

- The app's database user has only the privileges it needs and is never root or a superuser. Migrations can run with a separate user.
- Databases and Redis are never reachable from the internet. Bind them to localhost or a private network, firewall them, and in Docker don't publish their ports. Set a Redis password.
- Backups run automatically, are encrypted, live off the server, and get test-restored on a schedule. They are your defense against ransomware and mistakes. Laravel setup and a restore checklist: `assets/laravel/backup-setup.md`.
- Encrypt especially sensitive columns (third-party tokens, ID numbers) at the application level, for example with Laravel's `encrypted` cast, on top of disk encryption.

## Servers (VPS, mini PCs)

- Keep the OS, PHP or Node, web server, and database on supported, patched versions, and turn on automatic security updates.
- SSH with keys only, no root login, and fail2ban. The firewall allows only 80 and 443, plus SSH from trusted IPs or a VPN.
- The web server's user can't write to code folders, only to storage, cache, and upload folders.
- A CDN or WAF in front (such as Cloudflare) adds DDoS protection, bot rules, and rate limits. If you use one, firewall the origin so it accepts web traffic only from the CDN.

## Docker

- Don't publish database or Redis ports to the host; use an internal network.
- Run app containers as a non-root user. Pass secrets as environment files with tight permissions, never baked into images.
- Pin base image versions (ideally by digest), rebuild regularly to pick up patches, and scan images with Trivy or Docker Scout.
- Starting point: `assets/docker/docker-compose.secure.yml` (only the web server publishes a port, the database and Redis sit on an internal network).

## Domains and email

- Protect registrar and DNS accounts with MFA, and turn on the domain transfer lock.
- Set SPF, DKIM, and DMARC for every domain that sends email so attackers can't easily spoof it. Start DMARC at `p=none` with reports, then move to `quarantine` or `reject`. Since 1 February 2024, Gmail requires SPF or DKIM from every sender, and SPF, DKIM, and DMARC from senders of more than 5,000 messages a day (checked 2026-12-11). Records to copy: `assets/dns/email-auth.md`.

## Hosting platforms (Vercel, Netlify, and similar)

- Protect preview deployments, and keep production secrets out of preview environments.
- Old deployments keep their old bundles. After rotating a leaked public key, delete the deployments that still contain it.

## Shared hosting (cPanel, LiteSpeed)

Many Indonesian sites run on shared hosting with cPanel or a similar panel, often on LiteSpeed, which reads `.htaccess` like Apache.

- Turn on the panel's Force HTTPS switch, or add the redirect to `public/.htaccess`. The default Laravel `.htaccess` doesn't redirect.
- Some hosts add, drop, or replace security headers. Compare the headers your code sets with what `scripts/aegis_probe.py` sees on the live site. A mismatch means the host or server changes them, so fix it there.
- Remove Laravel's `trustProxies(at: '*')` when no CDN sits in front (the probe reports whether one does). Otherwise visitors can send a fake `X-Forwarded-For` and skip every IP-based limit. With a CDN, list its IP ranges instead of `'*'`.
- Host firewalls (ModSecurity, Imunify360, and others) often answer curl's default user agent with 403. That is the firewall, not an outage, so test with a browser or the probe before you call it down.

## Checklist

- [ ] No secrets in code, git, or the client bundle; leaked ones rotated
- [ ] Debug off; web root is the public folder; sensitive paths return 404
- [ ] HTTPS with HSTS; origin locked to the CDN if there is one
- [ ] Database and Redis private, least-privilege users, tested encrypted backups
- [ ] Server and containers patched, non-root, minimal ports
- [ ] SPF, DKIM, DMARC on sending domains
