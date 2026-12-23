# Laravel recipe: register, login, and password reset

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

An official starter kit or Fortify already covers this file well. Prefer it for new apps, check its settings against these steps, and build by hand only when the project already has custom auth.

## Register and login

**Steps**
1. Set password rules once. 15 characters is the floor when the password is the only factor; 8 is fine with MFA (NIST SP 800-63B-4).
2. Add the `login` rate limiter from `api-abuse.md` (5 per 15 minutes per account and IP).
3. Register: validate, create the user (the `hashed` cast hashes the password), log in, renew the session.
4. Login: same error for a wrong email or a wrong password, renew the session on success.
5. Logout by POST: log out, invalidate the session, renew the CSRF token.

**Key code**

```php
// app/Providers/AppServiceProvider.php, in boot()
use Illuminate\Validation\Rules\Password;

Password::defaults(fn () => Password::min(15)->uncompromised());
```

```php
// app/Http/Controllers/Auth/RegisterController.php
use App\Models\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Validation\Rules\Password;

class RegisterController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'email' => ['required', 'string', 'lowercase', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'confirmed', Password::defaults()],
        ]);

        $user = User::create($data);   // $fillable = name, email, password; the 'hashed' cast hashes it
        event(new Registered($user));  // sends the verification email when User implements MustVerifyEmail

        Auth::login($user);
        $request->session()->regenerate();

        return redirect()->route('dashboard');
    }
}
```

```php
// app/Http/Controllers/Auth/LoginController.php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Validation\ValidationException;

class LoginController extends Controller
{
    public function store(Request $request)
    {
        $credentials = $request->validate([
            'email' => ['required', 'string', 'email'],
            'password' => ['required', 'string'],
        ]);

        if (! Auth::attempt($credentials, $request->boolean('remember'))) {
            // One message for both cases, so nobody can test which emails have accounts.
            throw ValidationException::withMessages(['email' => 'These details do not match our records.']);
        }

        $request->session()->regenerate();

        return redirect()->intended(route('dashboard'));
    }

    public function destroy(Request $request)
    {
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect('/');
    }
}
```

```php
// routes/web.php
Route::middleware('guest')->group(function () {
    Route::post('/register', [RegisterController::class, 'store'])->middleware('throttle:register');
    Route::post('/login', [LoginController::class, 'store'])->middleware('throttle:login');
});
Route::post('/logout', [LoginController::class, 'destroy'])->middleware('auth')->name('logout');
```

Add a `register` limiter too, for example `Limit::perHour(10)->by('register:'.$request->ip())`, so bots can't create accounts in bulk.

**Tests** (Pest)

```php
use App\Models\User;

test('wrong password and unknown email give the same error', function () {
    $user = User::factory()->create();

    $this->post('/login', ['email' => $user->email, 'password' => 'wrong-password'])
        ->assertSessionHasErrors(['email' => 'These details do not match our records.']);
    $this->post('/login', ['email' => 'nobody@example.com', 'password' => 'wrong-password'])
        ->assertSessionHasErrors(['email' => 'These details do not match our records.']);
});

test('login is limited after 5 tries', function () {
    $user = User::factory()->create();
    foreach (range(1, 5) as $i) {
        $this->post('/login', ['email' => $user->email, 'password' => 'wrong-password']);
    }

    $this->post('/login', ['email' => $user->email, 'password' => 'wrong-password'])->assertStatus(429);
});

test('short passwords are rejected', function () {
    $this->post('/register', ['name' => 'A', 'email' => 'a@example.com',
        'password' => 'short', 'password_confirmation' => 'short'])
        ->assertSessionHasErrors('password');
});
```

`uncompromised()` asks the Have I Been Pwned range API, so in tests either `Http::fake()` it or set test-only defaults.

**Security notes to end with:** passwords hashed by the `hashed` cast, minimum length and breached-password check, login limited to 5 tries per 15 minutes per account and IP, one error message for wrong email or password, session renewed on login and destroyed on logout, logout only by POST. Open: MFA (required for owner and admin roles at Spartan and above), and whether email verification gates the pages that need it.

## Password reset

**Steps**
1. Use Laravel's password broker; it stores hashed, expiring, single-use tokens.
2. Always answer "If that email has an account, we sent a link", even for unknown emails. The docs example shows the error for unknown users, which tells attackers who has an account.
3. Limit requests: 3 per hour per account plus a per-IP cap (`api-abuse.md`), on top of the broker's own `throttle` setting in `config/auth.php`.
4. Keep the token lifetime short (`expire` in `config/auth.php`, 60 minutes by default).
5. After a reset, rotate the remember token and end the user's other sessions.

**Key code**

```php
// app/Providers/AppServiceProvider.php, in boot()
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;

RateLimiter::for('password-reset', fn (Request $request) => [
    Limit::perHour(3)->by('reset:'.Str::lower((string) $request->input('email'))),
    Limit::perHour(20)->by('reset-ip:'.$request->ip()),
]);
```

```php
// app/Http/Controllers/Auth/PasswordResetController.php
use App\Models\User;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password as PasswordRule;

class PasswordResetController extends Controller
{
    public function sendLink(Request $request)
    {
        $request->validate(['email' => ['required', 'email']]);

        Password::sendResetLink($request->only('email'));

        // The same answer whether or not the account exists.
        return back()->with('status', 'If that email has an account, we sent a reset link.');
    }

    public function reset(Request $request)
    {
        $request->validate([
            'token' => ['required'],
            'email' => ['required', 'email'],
            'password' => ['required', 'confirmed', PasswordRule::defaults()],
        ]);

        $status = Password::reset(
            $request->only('email', 'password', 'password_confirmation', 'token'),
            function (User $user, string $password) {
                $user->forceFill(['password' => Hash::make($password)])
                    ->setRememberToken(Str::random(60));
                $user->save();

                // With the database session driver: sign the user out everywhere else.
                DB::table('sessions')->where('user_id', $user->id)->delete();

                event(new PasswordReset($user));
            }
        );

        return $status === Password::PasswordReset
            ? redirect()->route('login')->with('status', __($status))
            : back()->withErrors(['email' => __($status)]);
    }
}
```

```php
// routes/web.php
Route::middleware('guest')->group(function () {
    Route::post('/forgot-password', [PasswordResetController::class, 'sendLink'])
        ->middleware('throttle:password-reset')->name('password.email');
    Route::post('/reset-password', [PasswordResetController::class, 'reset'])->name('password.update');
});
```

**Tests**

```php
use App\Models\User;
use Illuminate\Support\Facades\Notification;

test('unknown and known emails get the same answer', function () {
    Notification::fake();
    $user = User::factory()->create();

    $known = $this->post('/forgot-password', ['email' => $user->email]);
    $unknown = $this->post('/forgot-password', ['email' => 'nobody@example.com']);

    $known->assertSessionHas('status', 'If that email has an account, we sent a reset link.');
    $unknown->assertSessionHas('status', 'If that email has an account, we sent a reset link.');
});

test('reset requests are limited to 3 an hour per account', function () {
    $user = User::factory()->create();
    foreach (range(1, 3) as $i) {
        $this->post('/forgot-password', ['email' => $user->email]);
    }

    $this->post('/forgot-password', ['email' => $user->email])->assertStatus(429);
});
```

**Security notes to end with:** hashed single-use tokens that expire after 60 minutes, the same answer for known and unknown emails, 3 requests per hour per account plus an IP cap, new password checked against the same rules, remember token rotated and other sessions ended after a reset. Open: notify the user by email that the password changed.
