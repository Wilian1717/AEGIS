# Payment webhooks: how each provider signs its notifications

Use this when you write or review the endpoint a payment provider calls to say "this order is paid". The webhook URL is public, so anyone can post a fake "paid" event to it. The signature check is the only thing that tells a real notification from a fake one. Facts checked on 2026-12-24 against each provider's official SDK source and docs.

For full checkout code see `references/recipes-laravel-payments.md` and `references/recipes-nextjs-payments.md`. For the general webhook rules see `references/api-abuse.md`.

## Rules for every provider

1. **Verify first, then read.** Check the signature (or token) before you parse, log, or act on anything in the body. A bad or missing signature gets a 400 or 401 and nothing else.
2. **Use the raw body** when the provider signs the body (Stripe, Razorpay, Adyen's header signature). Frameworks that parse JSON and re-encode it change spaces and key order, and the check then fails, which tempts people to turn it off. Read the body as text or bytes first.
3. **Compare in constant time:** `hash_equals` (PHP), `crypto.timingSafeEqual` (Node, after checking both lengths match), `hmac.compare_digest` (Python), `ActiveSupport::SecurityUtils.secure_compare` (Rails), `subtle.ConstantTimeCompare` (Go), `CryptographicOperations.FixedTimeEquals` (.NET). A plain `==` leaks how many characters matched.
4. **Expect duplicates and odd order.** Every provider retries. Store each processed event ID with a unique constraint and skip repeats. Never assume "paid" arrives after "pending".
5. **Check the money, not just the event.** Load the order from your database by your own ID, and confirm the amount, currency, and status before marking it paid. Never mark it paid from the browser's success page.
6. **Answer fast.** Return 2xx quickly and do slow work (emails, invoices) in a queue, or the provider retries and you get more duplicates.
7. **Keep the secrets on the server**, in environment variables, and separate for test and live mode.

## Stripe

- Header: `Stripe-Signature`. It holds a timestamp `t` and one or more `v1` signatures (HMAC-SHA256 of `timestamp.payload` with the endpoint's signing secret).
- Use the SDK: `stripe.webhooks.constructEvent(rawBody, signatureHeader, endpointSecret)` in Node, `\Stripe\Webhook::constructEvent(...)` in PHP. It throws on a bad signature. Its default tolerance is 300 seconds (5 minutes): older timestamps are rejected, which blocks replays.
- Stripe's docs: "Any manipulation to the raw body ... causes the verification to fail." In Express, mount `express.raw({ type: 'application/json' })` on the webhook route only. In a Next.js Route Handler, use `await request.text()`.
- Never call `constructEventWithoutVerification` on a request that arrived at your endpoint. It skips the check entirely.
- Paid: for Checkout, `checkout.session.completed` with `payment_status !== 'unpaid'`. Log each `event.id` so duplicates are skipped.

## PayPal

- PayPal sends `PAYPAL-AUTH-ALGO`, `PAYPAL-CERT-URL`, `PAYPAL-TRANSMISSION-ID`, `PAYPAL-TRANSMISSION-SIG`, and `PAYPAL-TRANSMISSION-TIME` headers.
- Verify with `POST /v1/notifications/verify-webhook-signature`, sending `auth_algo`, `cert_url`, `transmission_id`, `transmission_sig`, `transmission_time` (from the headers), your own `webhook_id` (from your app's webhook settings, never from the request), and `webhook_event` (the event body). Act only when `verification_status` is `SUCCESS`.
- Events: `PAYMENT.CAPTURE.COMPLETED`, `PAYMENT.CAPTURE.DENIED`, `PAYMENT.CAPTURE.REFUNDED`, `BILLING.SUBSCRIPTION.*`, `PAYMENT.SALE.COMPLETED`.
- PayPal retries when it gets no 200 within 30 seconds. Make the handler idempotent by event `id`.

## Adyen

- Standard webhooks: the signature is in `additionalData.hmacSignature` of each `NotificationRequestItem`. It is a base64 HMAC-SHA256, with your HMAC key (hex) from the Customer Area, over `pspReference:originalReference:merchantAccountCode:merchantReference:value:currency:eventCode:success`, with an empty string for any missing field.
- Other webhook types (for example management webhooks) send the signature in the `hmacsignature` header, computed over the raw body. Do not deserialize before checking.
- Use the SDK's `HmacValidator` (`validateHMAC`) instead of building the string yourself. Adyen says to always verify the HMAC signature before processing.
- Also turn on basic authentication for the webhook, over HTTPS.
- Reply with 2xx within 10 seconds, or the notification goes to a retry queue. Check `eventCode` (for example `AUTHORISATION`) and `success` before marking an order paid.

## Razorpay

- Webhooks: header `X-Razorpay-Signature`, the hex HMAC-SHA256 of the raw body with your webhook secret. The Node SDK has `validateWebhookSignature(body, signature, secret)`, which compares in constant time. Razorpay's docs: "Do not parse or cast the webhook request body."
- Duplicates: the `x-razorpay-event-id` header identifies each event.
- Checkout callback (the browser posts back `razorpay_payment_id`, `razorpay_order_id`, `razorpay_signature`): the signature is `hmac_sha256(order_id + "|" + razorpay_payment_id, key_secret)`. Use the `order_id` you saved on your server when you created the order, not the one Checkout sends back (Razorpay's docs say this too). The SDK's `validatePaymentVerification` does it for orders, subscriptions (`payment_id|subscription_id`), and payment links.
- Paid: `payment.captured` or `order.paid`, then confirm the amount against your order.

## Midtrans

- Body field `signature_key` must equal SHA-512 of `order_id + status_code + gross_amount + key`, using the values exactly as sent (for example `"10000.00"`). Midtrans's docs (updated 7 December 2026) call the key the "Signature Secret Key"; older guides used the Server Key. Check in your Dashboard which one your account uses.
- Paid: `transaction_status` is `settlement`, or `capture` with `fraud_status` `accept` (cards). Midtrans also recommends confirming with the GET status API before you ship anything. The official SDKs' notification helpers (`new \Midtrans\Notification()` in PHP, `transaction.notification(...)` in Node) fetch the status from Midtrans for you.
- Midtrans sends several notifications per payment. Key duplicates on `order_id` plus `transaction_status`.

## Xendit

- Header `x-callback-token` must equal the webhook verification token from your Xendit Dashboard. It is a shared token, not a signature, so compare it in constant time and keep it secret.
- Xendit retries failed deliveries up to 6 times with exponential backoff. For the payments API, `payment_id` and `capture_id` identify unique events; for invoices, key on the invoice `id` plus status.
- Paid (invoices): status `PAID` or `SETTLED`, then check `external_id` and the amount against your order.

## What the scanner flags

| Rule | Severity | Meaning |
|---|---|---|
| `pay.webhook-unverified` | High | A file reads the request and acts on a paid event (Stripe, PayPal, Adyen, Razorpay, Midtrans, Xendit) and the project has no signature check for that provider anywhere |
| `pay.stripe-skip-verify` | High | `constructEventWithoutVerification` outside tests |
| `pay.webhook-check-elsewhere` | Low | The handler has no check, but another file that names the provider does. Fine if a middleware or helper runs it on this route; confirm it |
| `pay.signature-plain-compare` | Low | A signature or token compared with `==` or `===` |

These are leads: confirm each one by reading the route.
