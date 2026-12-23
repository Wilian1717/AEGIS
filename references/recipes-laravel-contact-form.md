# Laravel recipe: contact or inquiry form

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

## Contact or inquiry form

**Steps**
1. Rate limit the POST route: 3 per hour per IP (`api-abuse.md`).
2. Honeypot first, before validation, returning the normal success message (`api-abuse.md` has the field and the check).
3. Validate every field with formats and max lengths, and `exists:` for any product ID.
4. Build the Cloudflare Turnstile check now, switched off until its keys are set (the `if` in the code below, and the widget snippet). Turning it on when spam gets past the honeypot is then a setting, not new code. Always verify the token on the server: the widget alone stops nothing, and a token works once, for 5 minutes. Add `https://challenges.cloudflare.com` to the CSP's `script-src` and `frame-src`.
5. Store the inquiry, then queue the email. Put the visitor's address in `replyTo`, never in `from`, so your domain's SPF and DKIM still pass.
6. The inquiry is personal data: show a short privacy notice (`assets/privacy/contact-form-notice.md`) and set a retention period.

**Key code**

```php
// app/Http/Controllers/InquiryController.php
use App\Mail\NewInquiry;
use App\Models\Inquiry;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;

class InquiryController extends Controller
{
    public function store(Request $request)
    {
        if ($request->filled('website')) {   // honeypot: answer like a real send, keep nothing
            Log::info('Inquiry honeypot hit', ['ip' => $request->ip()]);

            return back()->with('status', 'Thanks, our sales team will reply soon.');
        }

        $data = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'email' => ['required', 'email', 'max:255'],
            'phone' => ['nullable', 'string', 'max:30', 'regex:/^[0-9+\-\s()]+$/'],
            'product_id' => ['nullable', 'integer', 'exists:products,id'],
            'message' => ['required', 'string', 'max:3000'],
        ]);

        if (config('services.turnstile.secret')) {
            $check = Http::asForm()->post('https://challenges.cloudflare.com/turnstile/v0/siteverify', [
                'secret' => config('services.turnstile.secret'),
                'response' => $request->input('cf-turnstile-response'),
                'remoteip' => $request->ip(),
            ]);
            abort_unless($check->json('success') === true, 422, 'Please complete the check and try again.');
        }

        $inquiry = Inquiry::create($data);   // $fillable lists exactly these fields
        Mail::to(config('mail.sales_address'))->queue(new NewInquiry($inquiry));

        return back()->with('status', 'Thanks, our sales team will reply soon.');
    }
}
```

```php
// routes/web.php
Route::post('/contact', [InquiryController::class, 'store'])->middleware('throttle:contact');
```

In the `NewInquiry` mailable, set `replyTo: [new Address($this->inquiry->email, $this->inquiry->name)]` in the envelope, keep the subject fixed (or the name trimmed with `Str::limit`), and render the message with `{{ }}` in the view, never `{!! !!}`.

```php
// config/services.php
'turnstile' => [
    'key' => env('TURNSTILE_SITE_KEY'),
    'secret' => env('TURNSTILE_SECRET_KEY'),
],
```

```blade
{{-- inside the <form>, so the widget adds its cf-turnstile-response field --}}
@if (config('services.turnstile.key'))
    <div class="cf-turnstile" data-sitekey="{{ config('services.turnstile.key') }}"></div>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
@endif
```

**Tests**

```php
use App\Models\Inquiry;
use Illuminate\Support\Facades\Mail;

test('a filled honeypot looks like success but stores and sends nothing', function () {
    Mail::fake();

    $this->post('/contact', ['website' => 'http://spam.example', 'name' => 'Bot',
        'email' => 'bot@example.com', 'message' => 'Buy now'])
        ->assertSessionHas('status');

    expect(Inquiry::count())->toBe(0);
    Mail::assertNothingQueued();
});

test('the form is limited to 3 posts an hour per IP', function () {
    Mail::fake();
    $form = ['name' => 'Ana', 'email' => 'ana@example.com', 'message' => 'Hello'];
    foreach (range(1, 3) as $i) {
        $this->post('/contact', $form);
    }

    $this->post('/contact', $form)->assertStatus(429);
});

test('an unknown product ID is rejected', function () {
    $this->post('/contact', ['name' => 'Ana', 'email' => 'ana@example.com', 'message' => 'Hi', 'product_id' => 999999])
        ->assertSessionHasErrors('product_id');
});
```

**Security notes to end with:** CSRF token, server-side validation with max lengths and `exists:`, honeypot with a fake success, 3 posts per hour per IP, Turnstile verified on the server when enabled, output escaped in the email and the admin view, visitor address only in Reply-To. Personal data: privacy notice shown, retention period set (or open). Open: switch Turnstile on (set the two keys) if it isn't on yet.
