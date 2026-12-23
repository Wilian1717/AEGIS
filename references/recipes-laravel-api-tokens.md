# Laravel recipe: Sanctum API tokens for apps and devices

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

## API tokens (Sanctum) for apps and devices

**Steps**
1. Use Sanctum tokens for other apps and devices (a POS tablet, a mobile app). A first-party SPA on the same domain uses Sanctum's cookie mode instead.
2. Give each token only the abilities it needs, and an expiry. Set a default `expiration` (minutes) in `config/sanctum.php`; Sanctum tokens never expire otherwise.
3. Show the token once. Sanctum stores only its SHA-256 hash.
4. Check abilities on the route, scope every query to the token's owner (and branch), and rate limit per token.
5. Let admins list and revoke tokens, for example when a tablet is lost.

**Key code**

```php
// bootstrap/app.php: register the ability middleware (Laravel 11 and later)
use Laravel\Sanctum\Http\Middleware\CheckAbilities;
use Laravel\Sanctum\Http\Middleware\CheckForAnyAbility;

->withMiddleware(function (Middleware $middleware): void {
    $middleware->alias([
        'abilities' => CheckAbilities::class,
        'ability' => CheckForAnyAbility::class,
    ]);
})
```

```php
// Issue a token for a registered device (an admin action, behind auth and a permission)
// The Device model uses Sanctum's HasApiTokens trait.
$token = $device->createToken('pos-'.$device->id, ['orders:create', 'menu:read'], now()->addDays(30));

return back()->with('token', $token->plainTextToken);   // shown once
```

```php
// routes/api.php (php artisan install:api creates it)
Route::middleware(['auth:sanctum', 'abilities:orders:create', 'throttle:api'])
    ->post('/orders', [Api\OrderController::class, 'store']);
```

```php
// app/Http/Controllers/Api/OrderController.php
use App\Http\Controllers\Controller;
use App\Models\Product;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate([
            'items' => ['required', 'array', 'min:1', 'max:100'],
            'items.*.product_id' => ['required', 'integer', 'exists:products,id'],
            'items.*.qty' => ['required', 'integer', 'min:1', 'max:999'],
        ]);

        $owner = $request->user();   // the device or user the token belongs to
        $products = Product::whereIn('id', array_column($data['items'], 'product_id'))
            ->where('branch_id', $owner->branch_id)   // only this branch's products
            ->get()->keyBy('id');
        abort_if($products->count() !== count(array_unique(array_column($data['items'], 'product_id'))), 422);

        $total = collect($data['items'])->sum(fn ($line) => $products[$line['product_id']]->price * $line['qty']);
        $order = $owner->orders()->create(['items' => $data['items'], 'total' => $total, 'status' => 'open']);

        return response()->json(['id' => $order->id, 'total' => $order->total], 201);
    }
}
```

**Tests**

```php
use App\Models\User;
use Laravel\Sanctum\Sanctum;

test('a token without the ability gets 403', function () {
    Sanctum::actingAs(User::factory()->create(), ['menu:read']);

    $this->postJson('/api/orders', ['items' => []])->assertForbidden();
});

test('a request without a token gets 401', function () {
    $this->postJson('/api/orders', ['items' => []])->assertUnauthorized();
});
```

**Security notes to end with:** tokens hashed by Sanctum, shown once, limited to named abilities, expiring (30 days here, plus a default in `config/sanctum.php`), checked on every route, queries scoped to the owner and branch, prices from the database, rate limited, revocable by admins. Open: device registration and PIN login for POS staff (`self-hosted-lan.md`).
