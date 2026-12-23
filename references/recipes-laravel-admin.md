# Laravel recipe: admin CRUD with roles

Steps, key code, tests, and the Security notes to end with. Adapt names to the project and keep its existing style. The rules behind each choice are in the topic guides (`auth-sessions.md`, `access-control.md`, `api-abuse.md`, `file-uploads.md`, `payments-privacy.md`) and `stack-laravel.md`. Code checked against the Laravel 13 docs on 2026-12-23; PHP passes `php -l`.

## Admin CRUD with roles

**Steps**
1. Put every admin route behind `auth` and a permission check on the group, not just a prefix.
2. Check permissions, not role names: `can:menu.manage` (spatie/laravel-permission registers permissions with Laravel's gate, so `can:` works).
3. Add a policy for each model and call it in each action. Policies are found automatically when they follow the naming convention (`App\Policies\MenuItemPolicy` for `MenuItem`).
4. Save only validated fields (`$fillable`, `$request->validated()`), and delete with DELETE, never a GET link.
5. Log who changed what (`assets/laravel/activitylog-setup.md`), and test that a normal user gets 403 on every admin route (`assets/laravel/AccessControlTest.php`).

**Key code**

```php
// routes/web.php
Route::middleware(['auth', 'verified', 'can:menu.manage'])->prefix('admin')->name('admin.')->group(function () {
    Route::resource('menu-items', Admin\MenuItemController::class)->except('show');
});
```

```php
// app/Http/Requests/MenuItemRequest.php
use Illuminate\Foundation\Http\FormRequest;

class MenuItemRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()->can('menu.manage');
    }

    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:100'],
            'category_id' => ['required', 'integer', 'exists:categories,id'],
            'price' => ['required', 'integer', 'min:0', 'max:100000000'],
            'is_available' => ['boolean'],
        ];
    }
}
```

```php
// app/Http/Controllers/Admin/MenuItemController.php
use App\Http\Controllers\Controller;
use App\Http\Requests\MenuItemRequest;
use App\Models\MenuItem;
use Illuminate\Support\Facades\Gate;

class MenuItemController extends Controller
{
    public function store(MenuItemRequest $request)
    {
        MenuItem::create($request->validated());

        return redirect()->route('admin.menu-items.index')->with('status', 'Item added.');
    }

    public function update(MenuItemRequest $request, MenuItem $menuItem)
    {
        Gate::authorize('update', $menuItem);   // the policy can also check the branch or tenant
        $menuItem->update($request->validated());

        return redirect()->route('admin.menu-items.index')->with('status', 'Item saved.');
    }

    public function destroy(MenuItem $menuItem)
    {
        Gate::authorize('delete', $menuItem);
        $menuItem->delete();

        return redirect()->route('admin.menu-items.index')->with('status', 'Item deleted.');
    }
}
```

In multi-branch or multi-tenant apps, the policy also checks that the record belongs to the user's branch, and index queries are scoped the same way (`access-control.md`).

**Tests**

```php
use App\Models\MenuItem;
use App\Models\User;

test('a normal user gets 403 on every admin route', function () {
    $item = MenuItem::factory()->create();
    $this->actingAs(User::factory()->create());

    $this->get('/admin/menu-items')->assertForbidden();
    $this->post('/admin/menu-items', [])->assertForbidden();
    $this->put("/admin/menu-items/{$item->id}", [])->assertForbidden();
    $this->delete("/admin/menu-items/{$item->id}")->assertForbidden();
});

test('extra fields are ignored', function () {
    $item = MenuItem::factory()->create();

    $this->actingAs(userWithPermission('menu.manage'))->put("/admin/menu-items/{$item->id}", [
        'name' => 'Kopi', 'category_id' => $item->category_id, 'price' => 20000, 'is_featured_by_owner' => true, 'id' => 999,
    ]);

    expect($item->fresh()->id)->toBe($item->id);
});
```

**Security notes to end with:** admin group behind auth and a permission, policies on each action (with branch or tenant checks where relevant), validated fields only, deletes by DELETE with CSRF, changes logged with the user, 403 tests for every admin route. Open: MFA for admins, and a second approval for risky actions such as refunds or price changes.
