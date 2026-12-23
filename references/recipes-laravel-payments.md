# Laravel recipe: checkout and payment webhooks (Midtrans, Xendit, Stripe)

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

## Checkout (Midtrans, Xendit, Stripe)

**Steps**
1. Build the order on the server from database prices. Never accept a price, total, or discount from the browser.
2. Save the order as `pending` with a unique order number, then ask the provider for a payment page.
3. Send the customer to that page. The success redirect only shows "we're checking your payment": it never marks the order paid, because anyone can open that URL.
4. Mark the order paid only in the webhook (next section), after verifying the signature and the amount.
5. Add the provider's domains to the CSP (`browser-defenses.md`). Keep server keys in `.env`, never in JavaScript.

**Key code**

```php
// app/Http/Controllers/CheckoutController.php
use App\Models\Order;
use App\Models\Product;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

class CheckoutController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate([
            'items' => ['required', 'array', 'min:1', 'max:50'],
            'items.*.product_id' => ['required', 'integer', 'distinct', 'exists:products,id'],
            'items.*.qty' => ['required', 'integer', 'min:1', 'max:99'],
        ]);

        $order = DB::transaction(function () use ($data, $request) {
            $products = Product::whereIn('id', array_column($data['items'], 'product_id'))->get()->keyBy('id');
            $total = 0;
            foreach ($data['items'] as $line) {
                $total += $products[$line['product_id']]->price * $line['qty'];   // price from the database
            }

            return $request->user()->orders()->create([
                'number' => 'ORD-'.Str::upper(Str::random(12)),
                'items' => $data['items'],
                'total' => $total,          // whole rupiah
                'status' => 'pending',
            ]);
        });

        return redirect()->away($this->midtransPaymentUrl($order));
    }

    private function midtransPaymentUrl(Order $order): string
    {
        $url = config('services.midtrans.production')
            ? 'https://app.midtrans.com/snap/v1/transactions'
            : 'https://app.sandbox.midtrans.com/snap/v1/transactions';

        return Http::withBasicAuth(config('services.midtrans.server_key'), '')
            ->post($url, ['transaction_details' => ['order_id' => $order->number, 'gross_amount' => $order->total]])
            ->throw()
            ->json('redirect_url');   // or json('token') for the Snap popup
    }

    private function xenditInvoiceUrl(Order $order): string
    {
        return Http::withBasicAuth(config('services.xendit.secret_key'), '')
            ->post('https://api.xendit.co/v2/invoices', [
                'external_id' => $order->number,
                'amount' => $order->total,
                'payer_email' => $order->user->email,
                'description' => 'Order '.$order->number,
                'success_redirect_url' => route('orders.show', $order),
                'failure_redirect_url' => route('orders.show', $order),
            ])
            ->throw()
            ->json('invoice_url');
    }

    private function stripeCheckoutUrl(Order $order): string
    {
        $stripe = new \Stripe\StripeClient(config('services.stripe.secret'));
        $session = $stripe->checkout->sessions->create([
            'mode' => 'payment',
            'line_items' => [[
                'quantity' => 1,
                'price_data' => [
                    'currency' => 'idr',
                    'unit_amount' => $order->total * 100,   // Stripe counts IDR in cents (two decimals)
                    'product_data' => ['name' => 'Order '.$order->number],
                ],
            ]],
            'client_reference_id' => (string) $order->id,
            'metadata' => ['order_number' => $order->number],
            'success_url' => route('orders.show', $order),
            'cancel_url' => route('cart'),
        ]);

        return $session->url;
    }
}
```

For the Snap popup instead of a redirect, load `https://app.sandbox.midtrans.com/snap/snap.js` (production: `https://app.midtrans.com/snap/snap.js`) with `data-client-key` set to the client key, and call `window.snap.pay(token)`. The client key is public; the server key is not.

**Tests**

```php
use App\Models\Product;
use App\Models\User;
use Illuminate\Support\Facades\Http;

test('the total comes from the database, not the request', function () {
    Http::fake(['*midtrans.com/*' => Http::response(['token' => 't', 'redirect_url' => 'https://pay.example/t'])]);
    $product = Product::factory()->create(['price' => 50000]);

    $this->actingAs($user = User::factory()->create())->post('/checkout', [
        'items' => [['product_id' => $product->id, 'qty' => 2, 'price' => 1]],
        'total' => 1,
    ]);

    expect($user->orders()->first()->total)->toBe(100000);
});

test('opening the success page does not mark the order paid', function () {
    $user = User::factory()->create();
    $order = $user->orders()->create(['number' => 'ORD-TEST', 'items' => [], 'total' => 1000, 'status' => 'pending']);

    $this->actingAs($user)->get(route('orders.show', $order));

    expect($order->fresh()->status)->toBe('pending');
});
```

**Security notes to end with:** prices and totals computed on the server, order saved as pending before payment, paid status set only by the verified webhook, server keys only in `.env`, provider domains added to the CSP. Open: refunds and cancellations need their own permission checks (`access-control.md`).

## Webhook endpoint (payment notifications)

**Steps**
1. Exempt only the webhook routes from CSRF: `$middleware->preventRequestForgery(except: ['webhooks/*'])` (Laravel 13; `validateCsrfTokens` in 11 and 12). The docs also allow putting them outside the `web` group.
2. Verify the provider's signature with a constant-time comparison before reading anything else.
3. Check that the order exists and the amount matches what you stored.
4. Make it idempotent: providers resend notifications, so record each processed event (with its status, because one payment can send pending and then settlement) and lock the order row while updating.
5. Answer 200 quickly and queue anything slow (emails, stock updates).

**Key code**

```php
// app/Http/Controllers/PaymentWebhookController.php
use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class PaymentWebhookController extends Controller
{
    public function midtrans(Request $request)
    {
        $p = $request->all();
        // Midtrans: SHA-512 of order_id + status_code + gross_amount + key, using the values exactly as sent.
        // The current docs call the key the "signature secret key": confirm in your dashboard which key that is.
        $expected = hash('sha512', ($p['order_id'] ?? '').($p['status_code'] ?? '').($p['gross_amount'] ?? '')
            .config('services.midtrans.server_key'));
        abort_unless(hash_equals($expected, (string) ($p['signature_key'] ?? '')), 403);

        $paid = ($p['transaction_status'] ?? '') === 'settlement'
            || (($p['transaction_status'] ?? '') === 'capture' && ($p['fraud_status'] ?? '') === 'accept');
        $failed = in_array($p['transaction_status'] ?? '', ['deny', 'cancel', 'expire', 'failure'], true);

        // Midtrans sends several notifications per transaction (pending, then settlement), so the
        // event key includes the status. Keying on the transaction ID alone would drop the settlement.
        $eventId = ($p['transaction_id'] ?? '').':'.($p['transaction_status'] ?? '');

        return $this->apply('midtrans', $eventId, (string) $p['order_id'],
            (int) round((float) $p['gross_amount']), $paid, $failed);
    }

    public function xendit(Request $request)
    {
        abort_unless(hash_equals((string) config('services.xendit.callback_token'),
            (string) $request->header('x-callback-token')), 403);

        $status = (string) $request->input('status');

        return $this->apply('xendit', $request->input('id').':'.$status, (string) $request->input('external_id'),
            (int) round((float) $request->input('amount')), in_array($status, ['PAID', 'SETTLED'], true), $status === 'EXPIRED');
    }

    public function stripe(Request $request)
    {
        try {
            $event = \Stripe\Webhook::constructEvent($request->getContent(),
                (string) $request->header('Stripe-Signature'), config('services.stripe.webhook_secret'));
        } catch (\Stripe\Exception\SignatureVerificationException | \Stripe\Exception\UnexpectedValueException $e) {
            abort(400);
        }

        if (! in_array($event->type, ['checkout.session.completed', 'checkout.session.async_payment_succeeded'], true)) {
            return response()->noContent();
        }
        $session = $event->data->object;
        $order = Order::findOrFail((int) $session->client_reference_id);

        return $this->apply('stripe', $event->id, $order->number, intdiv((int) $session->amount_total, 100),
            $session->payment_status !== 'unpaid', false);
    }

    private function apply(string $provider, string $eventId, string $orderNumber, int $amount, bool $paid, bool $failed)
    {
        DB::transaction(function () use ($provider, $eventId, $orderNumber, $amount, $paid, $failed) {
            // A unique index on (provider, event_id) makes a resent notification a no-op.
            $isNew = DB::table('webhook_events')->insertOrIgnore([
                'provider' => $provider, 'event_id' => $eventId, 'created_at' => now(),
            ]);
            if (! $isNew) {
                return;
            }

            $order = Order::where('number', $orderNumber)->lockForUpdate()->firstOrFail();
            if ($order->status === 'paid' || $amount !== $order->total) {
                return;   // already paid, or the amount doesn't match: never mark it paid
            }
            if ($paid) {
                $order->update(['status' => 'paid', 'paid_at' => now()]);
            } elseif ($failed) {
                $order->update(['status' => 'failed']);
            }
        });

        return response()->noContent();
    }
}
```

For extra certainty on money, confirm with the provider before marking paid: Midtrans has a Get Status API (`/v2/{order_id}/status`), Xendit has `GET https://api.xendit.co/v2/invoices/{id}`, and Stripe lets you retrieve the session.

**Tests**

```php
use App\Models\Order;

test('a bad signature is rejected and changes nothing', function () {
    $order = Order::factory()->create(['number' => 'ORD-1', 'total' => 10000, 'status' => 'pending']);

    $this->postJson('/webhooks/midtrans', ['order_id' => 'ORD-1', 'status_code' => '200',
        'gross_amount' => '10000.00', 'transaction_status' => 'settlement', 'signature_key' => 'fake'])
        ->assertForbidden();

    expect($order->fresh()->status)->toBe('pending');
});

test('a resent notification is processed once, and a wrong amount never marks paid', function () {
    $order = Order::factory()->create(['number' => 'ORD-2', 'total' => 10000, 'status' => 'pending']);
    $body = fn ($amount) => ['order_id' => 'ORD-2', 'status_code' => '200', 'gross_amount' => $amount,
        'transaction_status' => 'settlement', 'transaction_id' => 'tx-'.$amount,
        'signature_key' => hash('sha512', 'ORD-2'.'200'.$amount.config('services.midtrans.server_key'))];

    $this->postJson('/webhooks/midtrans', $body('500.00'))->assertNoContent();
    expect($order->fresh()->status)->toBe('pending');

    $this->postJson('/webhooks/midtrans', $body('10000.00'))->assertNoContent();
    $this->postJson('/webhooks/midtrans', $body('10000.00'))->assertNoContent();
    expect($order->fresh()->status)->toBe('paid');
});
```

**Security notes to end with:** signatures verified with constant-time comparison before any processing, amount and order checked against the database, idempotent with a unique event record and a row lock, CSRF exempt only for the webhook paths, fast 200 with slow work queued. Open: alert on repeated bad signatures (`logging-monitoring.md`).
