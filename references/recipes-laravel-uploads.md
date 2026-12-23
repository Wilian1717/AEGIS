# Laravel recipe: file and image uploads

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

## File or image upload

**Steps**
1. Authorize first: only users allowed to edit the record may upload.
2. Validate the real type, the size, and the dimensions. The `image` rule rejects SVG by default because SVG can carry scripts; keep it that way.
3. Store under a generated name (`store()` does this). Private files go on the `local` disk (`storage/app/private`); only truly public images go on `public`.
4. Re-encode images (Intervention Image, or Spatie Media Library conversions) to strip metadata and anything hidden inside.
5. Limit uploads: 20 per hour per user. Serve private files through a controller that authorizes again.

**Key code**

```php
// app/Http/Controllers/MenuPhotoController.php
use App\Models\MenuItem;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Storage;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\File;

class MenuPhotoController extends Controller
{
    public function store(Request $request, MenuItem $menuItem)
    {
        Gate::authorize('update', $menuItem);

        $request->validate([
            'photo' => ['required', File::image()->max('5mb')
                ->dimensions(Rule::dimensions()->maxWidth(4000)->maxHeight(4000))],
        ]);

        $path = $request->file('photo')->store('menu-photos', 'local');   // random name, private disk
        // Re-encode here before publishing (for example to WebP), then delete the original.

        if ($menuItem->photo_path) {
            Storage::disk('local')->delete($menuItem->photo_path);
        }
        $menuItem->update(['photo_path' => $path]);

        return back()->with('status', 'Photo uploaded.');
    }

    public function show(MenuItem $menuItem)
    {
        Gate::authorize('view', $menuItem);
        abort_unless($menuItem->photo_path, 404);

        return Storage::disk('local')->response($menuItem->photo_path);
    }
}
```

```php
// routes/web.php
Route::middleware('auth')->group(function () {
    Route::post('/menu-items/{menuItem}/photo', [MenuPhotoController::class, 'store'])->middleware('throttle:uploads');
    Route::get('/menu-items/{menuItem}/photo', [MenuPhotoController::class, 'show']);
});
```

**Tests**

```php
use App\Models\MenuItem;
use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;

test('a staff member without permission cannot upload', function () {
    Storage::fake('local');
    $item = MenuItem::factory()->create();

    $this->actingAs(User::factory()->create())
        ->post("/menu-items/{$item->id}/photo", ['photo' => UploadedFile::fake()->image('a.jpg', 800, 600)])
        ->assertForbidden();
});

test('SVG files are rejected', function () {
    Storage::fake('local');
    $item = MenuItem::factory()->create();
    $svg = UploadedFile::fake()->createWithContent('logo.svg', '<svg onload="alert(1)"></svg>');

    $this->actingAs(userWithPermission('menu.manage'))
        ->post("/menu-items/{$item->id}/photo", ['photo' => $svg])
        ->assertSessionHasErrors('photo');
});

test('the stored name is not the uploaded name', function () {
    Storage::fake('local');
    $item = MenuItem::factory()->create();

    $this->actingAs(userWithPermission('menu.manage'))
        ->post("/menu-items/{$item->id}/photo", ['photo' => UploadedFile::fake()->image('../../evil.php.jpg')]);

    expect($item->fresh()->photo_path)->not->toContain('evil');
});
```

`userWithPermission()` stands for whatever helper the project uses to make an authorized user.

**Security notes to end with:** permission checked before upload and before download, real type, size (5 MB), and dimension limits, SVG rejected, generated file names, private disk, images re-encoded, 20 uploads per hour per user. Open: malware scanning if staff upload documents, not just images.
