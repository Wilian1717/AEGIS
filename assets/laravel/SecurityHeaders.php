<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Response;

/**
 * Aegis: security headers and a nonce-based Content Security Policy for Laravel.
 *
 * 1. Save as app/Http/Middleware/SecurityHeaders.php
 * 2. Register it in bootstrap/app.php (Laravel 11 and newer):
 *        ->withMiddleware(function (Middleware $middleware) {
 *            $middleware->append(\App\Http\Middleware\SecurityHeaders::class);
 *        })
 * 3. The nonce is added to the tags that @vite prints. For your own inline scripts use:
 *        <script nonce="{{ Vite::cspNonce() }}">...</script>
 * 4. Keep REPORT_ONLY = true until the browser console shows no CSP reports, then set it to false.
 *
 * Notes:
 * - The standard Alpine.js build needs 'unsafe-eval' in script-src; the @alpinejs/csp build doesn't.
 * - During `npm run dev`, Vite serves scripts from another port; keep REPORT_ONLY on locally,
 *   or add the dev server to script-src and connect-src.
 * - Behind Cloudflare or a load balancer, configure trustProxies so isSecure() is correct.
 */
class SecurityHeaders
{
    private const REPORT_ONLY = true;

    public function handle(Request $request, Closure $next): Response
    {
        Vite::useCspNonce();

        $response = $next($request);

        $nonce = Vite::cspNonce();
        $csp = implode('; ', [
            "default-src 'self'",
            "script-src 'self' 'nonce-{$nonce}'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: https:",
            "font-src 'self' data:",
            // Add websocket and API hosts here, for example wss://your-reverb-host or a payment SDK.
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
        ]);

        $response->headers->set(
            self::REPORT_ONLY ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy',
            $csp
        );
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Cross-Origin-Opener-Policy', 'same-origin');

        // Browsers remember HSTS, so never send it from a local site (see browser-defenses.md).
        if ($request->isSecure() && ! app()->environment('local')) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }

        // PHP adds X-Powered-By on its own; also set expose_php = Off in php.ini.
        if (function_exists('header_remove')) {
            header_remove('X-Powered-By');
        }

        return $response;
    }
}
