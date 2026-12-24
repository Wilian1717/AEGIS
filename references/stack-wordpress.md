# WordPress: sites, plugins, and themes

Check the version in `wp-includes/version.php` (or `roots/wordpress` in a Bedrock `composer.json`). Facts below were checked on 2026-12-24 against wordpress.org, developer.wordpress.org (the handbooks and code reference), and the WordPress/WordPress source on GitHub.

- **WordPress:** 7.2 is current (8 December 2026). "While only the latest version of WordPress is officially supported, the Security Team also backports fixes to older versions as a courtesy." The last security release was 7.1.5 (18 November 2026), the fifth for 7.1 between September and November. `scripts/aegis_scan.py` flags core older than the 7.2 series, and `scripts/aegis_probe.py` does the same from the generator tag.
- **Server:** the requirements page asks for PHP 8.3 or later and MariaDB 10.11+ or MySQL 8.4+. The hosting handbook recommends PHP 8.4 or later for production and notes PHP 8.2 reaches end of life on 31 December 2026.
- **Plugins and themes** run with full access to the site and its database. Treat each one as your own code. The hardening page says to get them only from the WordPress.org directory or well-known companies, keep them updated, and delete the ones you don't use.

`scripts/aegis_scan.py` checks the patterns in this guide (rules named `wp.*` and `php.*-request`). It skips WordPress core, so findings point at your plugins, themes, and `wp-config.php`.

## The rule: validate early, escape late, check who and check intent

- **Input:** "Data validation should be performed as early as possible." Validate against what you expect (an allowlist, `absint()`, `is_email()`), and sanitize what you store: `sanitize_text_field()`, `sanitize_textarea_field()`, `sanitize_email()`, `sanitize_key()`, `sanitize_file_name()`. WordPress adds slashes to request data, so call `wp_unslash()` first.
- **Output:** "You always want to escape when you echo, not before." See "Output and XSS" below.
- **Who:** every action that reads private data or changes anything checks `current_user_can('the_capability')`. Pick the narrowest capability, or register your own.
- **Intent:** every form and AJAX call that changes data checks a nonce. A nonce stops CSRF, nothing more: "Nonces should never be relied on for authentication, authorization, or access control." Nonces last one day by default (12 to 24 hours) and are not single-use, so never use one as a one-time token.
- **`is_admin()` is not a permission check.** Its own docs: "Does not check if the user is an administrator; use current_user_can()". It is true for every `admin-ajax.php` request, even from a logged-out visitor, because that file defines `WP_ADMIN`.

## AJAX, admin-post, and form handlers

```php
add_action( 'wp_ajax_shop_delete_order', 'shop_delete_order' );
function shop_delete_order() {
	check_ajax_referer( 'shop_delete_order' );           // intent: dies with 403 on a bad nonce
	if ( ! current_user_can( 'delete_shop_orders' ) ) {  // who
		wp_send_json_error( null, 403 );
	}
	$id = absint( $_POST['id'] ?? 0 );
	// ... delete order $id, after checking it exists
	wp_send_json_success();
}
```

- `wp_ajax_{action}` runs for any logged-in user. With open registration, that means anyone who signs up as a subscriber, so a handler without a capability check gives every subscriber the action.
- `wp_ajax_nopriv_{action}` "Fires non-authenticated Ajax actions for logged-out users." Everything it does is public: validate every field, rate-limit it, and never let it change settings, users, or other people's data.
- Forms posted to `admin-post.php` (`admin_post_{action}`) follow the same rules. In the form, `wp_nonce_field('shop_export')`. In the handler, `check_admin_referer('shop_export')`, which checks the nonce and the referrer and ends with 403 on failure, then `current_user_can()`.
- The Settings API (`register_setting()` with a `sanitize_callback`) checks the nonce and `manage_options` for you.

## REST API routes

```php
register_rest_route( 'shop/v1', '/orders/(?P<id>\d+)', array(
	'methods'             => WP_REST_Server::EDITABLE,
	'callback'            => 'shop_update_order',
	'permission_callback' => fn( $request ) => current_user_can( 'edit_shop_order', (int) $request['id'] ),
	'args'                => array( 'status' => array( 'type' => 'string', 'enum' => array( 'paid', 'shipped' ), 'required' => true ) ),
) );
```

- Every route needs a `permission_callback`. Since 5.5, a missing one only logs a `_doing_it_wrong` notice; the route still works for anyone. "If your REST API endpoint is public, you can use `__return_true`". Use it only for public, read-only data.
- Logged-in requests from your own pages use cookie auth, which needs the `wp_rest` nonce in `X-WP-Nonce` (from `wp_create_nonce('wp_rest')`). "If no nonce is provided the API will set the current user to 0", so the request runs as a logged-out visitor.
- Apps and scripts use Application Passwords (built in since 5.6). WordPress offers them only on HTTPS sites and local environments. The Basic Authentication plugin is for development only.
- `/wp-json/wp/v2/users` lists everyone who has published a post to anonymous visitors, and each `slug` comes from the login name unless changed. That helps password guessing, so change author slugs (user_nicename) or hide the endpoint from logged-out visitors, and keep a login limit.

## Database ($wpdb)

```php
$rows = $wpdb->get_results( $wpdb->prepare(
	"SELECT * FROM {$wpdb->prefix}shop_orders WHERE user_id = %d AND status = %s AND note LIKE %s",
	get_current_user_id(), $status, '%' . $wpdb->esc_like( $term ) . '%'
) );
$wpdb->update( "{$wpdb->prefix}shop_orders", array( 'status' => 'paid' ), array( 'id' => $id ), array( '%s' ), array( '%d' ) );
```

- Placeholders: `%d` (integer), `%f` (float), `%s` (string), and `%i` for table and column names (6.2 and later). "All placeholders MUST be left unquoted in the query string." Write a literal `%` as `%%`.
- LIKE wildcards go in the argument, not the query: pass the complete `'%...%'` string, with the user's part wrapped in `$wpdb->esc_like()`.
- `IN` lists: build placeholders with `implode( ',', array_fill( 0, count( $ids ), '%d' ) )` and pass the IDs.
- `{$wpdb->prefix}` and `$wpdb->posts` in the query are fine. Any other variable goes through `prepare()`, `absint()`, or an allowlist (for `ORDER BY`, map the choice to a fixed column name).
- `esc_sql()` is safe only inside quotes. Prefer `prepare()`.
- A `phpcs:ignore WordPress.DB.PreparedSQL` comment means someone marked the query as reviewed. The scanner shows those as Low leads; check that every variable really is safe.

## Output and XSS

- `esc_html()` for text inside tags, `esc_attr()` for attribute values, `esc_url()` for `href` and `src` (`esc_url_raw()` when storing), `esc_js()` for inline JavaScript, `esc_textarea()` inside `<textarea>`.
- When HTML is allowed: `wp_kses_post()` keeps the tags allowed in post content, `wp_kses( $html, $allowed )` keeps only the tags you list. Both strip `javascript:` links.
- Never echo `$_GET`, `$_POST`, `$_REQUEST`, or `$_COOKIE` directly, including inside `<?= ?>` and `printf()`. `echo esc_html( wp_unslash( $_GET['s'] ?? '' ) );`
- Translations are output too: `esc_html__()`, `esc_attr_e()`. If something must be escaped early, name it `$x_escaped` so reviewers can see it.

## Uploads, redirects, and other dangerous calls

- **Uploads:** `wp_handle_upload( $_FILES['file'], array( 'test_form' => false, 'mimes' => array( 'pdf' => 'application/pdf' ) ) )`. It checks the real file type with `wp_check_filetype_and_ext()`, which treats a mismatch between content and extension as dangerous. Never `move_uploaded_file()` straight into a public folder. Block PHP in `wp-content/uploads/` at the web server, and keep private files (receipts, IDs) outside it, served through a handler that checks permission.
- **Redirects:** `wp_safe_redirect( $url ); exit;`. It sends other hosts to the admin URL instead (add allowed ones with the `allowed_redirect_hosts` filter). `wp_redirect()` checks no host, so never pass it a URL from the request.
- **unserialize:** never `unserialize()` or `maybe_unserialize()` data from a request or cookie: it can build objects that run code (PHP object injection). Use `json_decode()`.
- **extract($_POST):** turns every field into a variable an attacker can set. Read fields one by one.
- **Logins:** call `wp_set_auth_cookie()` only after `wp_check_password()` or a single-use, expiring token tied to that user, never with an ID from the request.
- **Direct file access:** start plugin files with `defined( 'ABSPATH' ) || exit;`.

## wp-config.php and the server

- **Debug:** `WP_DEBUG` false on the live site ("It is not recommended to use WP_DEBUG or the other debug tools on live sites"). `WP_DEBUG_DISPLAY` is true unless set to false. `WP_DEBUG_LOG` true writes to `wp-content/debug.log`, and "Placing error logs in publicly accessible locations is a security risk." If you need a log, give it a path outside the web root. Tie debug to `WP_ENVIRONMENT_TYPE` (local, development, staging, production; any other value counts as production).
- **File editing:** `define( 'DISALLOW_FILE_EDIT', true );` removes the plugin and theme code editor, so a stolen admin login can't write PHP from the browser. `DISALLOW_FILE_MODS` also blocks installs and updates from the admin; use it when you deploy from git.
- **Keys and salts:** set all 8 (`AUTH_KEY`, `SECURE_AUTH_KEY`, `LOGGED_IN_KEY`, `NONCE_KEY`, and the 4 matching `_SALT`s) from https://api.wordpress.org/secret-key/1.1/salt/ or environment variables. If they still say "put your unique phrase here", WordPress uses random values stored in the database instead. New values log everyone out, which is the right move after a breach.
- **Secrets:** keep `wp-config.php` out of git and read `DB_PASSWORD` and the salts from the environment (`getenv()`). The hardening page suggests moving `wp-config.php` one folder above the site and making it readable only by you and the web server (400 or 440).
- **HTTPS:** `define( 'FORCE_SSL_ADMIN', true );` and redirect all HTTP at the server.
- **Database and files:** the hardening page says the database user needs only SELECT, INSERT, UPDATE, and DELETE day to day (updates may need more, so cut privileges only with a tested backup), and suggests 755 for folders and 644 for files.
- **Headers:** WordPress sends `X-Frame-Options` only on the login and admin screens. Add HSTS, a CSP, `X-Content-Type-Options`, and `frame-ancestors` at the server (`assets/nginx/`), the CDN, or a `send_headers` hook.
- **Logins:** WordPress core does not limit failed logins. Add a limit (a login-limit or security plugin, fail2ban, or the CDN or WAF) and two-step login for admins, as the hardening page recommends.
- **XML-RPC:** the `xmlrpc_enabled` filter only turns off methods that need a login; pingbacks stay on. If no app needs it (the WordPress mobile app, Jetpack, and some publishing tools do), block `/xmlrpc.php` at the server.
- **Updates:** turn on automatic updates, and remove plugins that are no longer maintained.

## Danger patterns to search for

```
$wpdb->query( "   ->get_results( "   ->get_var( "   ->prepare( "...$   (variables in SQL?)
register_rest_route(   (permission_callback missing, or __return_true on a write route?)
wp_ajax_   admin_post_   (nonce AND current_user_can in the handler?)
wp_ajax_nopriv_   admin_post_nopriv_   (meant to be public? changes data?)
is_admin()   (used to decide who may do something?)
echo $_GET   <?= $_   printf( ... $_POST   (escaped with esc_html, esc_attr, esc_url?)
wp_redirect( $_   maybe_unserialize( $_   unserialize(   extract( $_
wp_set_auth_cookie(   wp_set_current_user(   move_uploaded_file(
define( 'WP_DEBUG', true   WP_DEBUG_LOG   put your unique phrase here
DISALLOW_FILE_EDIT   FORCE_SSL_ADMIN   (missing from wp-config.php?)
```
