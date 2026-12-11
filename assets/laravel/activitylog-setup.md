# Audit log for admin actions with spatie/laravel-activitylog

Records who changed what and when: role changes, deletions, refunds, price changes, exports, and settings. When something goes wrong, this is how you find out what happened and who did it.

Checked against the package docs on 2026-12-11. v5 needs PHP 8.4 and Laravel 13.32 or newer. Older apps use v4 (PHP 8.0, Laravel 8 or newer); the differences are listed at the end.

## 1. Install

```bash
composer require spatie/laravel-activitylog
php artisan vendor:publish --provider="Spatie\Activitylog\ActivitylogServiceProvider" --tag="activitylog-migrations"
php artisan vendor:publish --provider="Spatie\Activitylog\ActivitylogServiceProvider" --tag="activitylog-config"
php artisan migrate
```

If your models use UUIDs, change `subject_id` and `causer_id` in the published migration before you run it.

## 2. Log changes to important models

Log only the fields that matter, and never passwords, tokens, or full card or ID numbers.

```php
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

class Order extends Model
{
    use LogsActivity;

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()
            ->logOnly(['status', 'total', 'assigned_to'])
            ->logOnlyDirty()
            ->dontLogEmptyChanges()
            ->useLogName('orders');
    }
}
```

For the User model, log roles and status, and exclude secrets: `->logExcept(['password', 'remember_token'])`.

## 3. Log admin actions by hand

For actions that aren't a model change, like an export or a login as another user:

```php
<?php

activity()
    ->causedBy($request->user())
    ->performedOn($customer)
    ->withProperties(['ip' => $request->ip(), 'rows' => $count])
    ->log('exported customer list');
```

## 4. Keep it trustworthy

An audit log only helps if nobody can quietly edit it.

- Don't build edit or delete screens for the log. Show it read-only to owners.
- On MySQL, block changes in the database too, with a migration like this one. Old rows can still be deleted by the cleanup command once they pass the retention period.

```php
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared("CREATE TRIGGER activity_log_no_update BEFORE UPDATE ON activity_log FOR EACH ROW
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'activity_log is append-only'");

        DB::unprepared("CREATE TRIGGER activity_log_keep_recent BEFORE DELETE ON activity_log FOR EACH ROW
            BEGIN
                IF OLD.created_at > NOW() - INTERVAL 365 DAY THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'activity_log rows younger than 365 days are kept';
                END IF;
            END");
    }

    public function down(): void
    {
        DB::unprepared('DROP TRIGGER IF EXISTS activity_log_no_update');
        DB::unprepared('DROP TRIGGER IF EXISTS activity_log_keep_recent');
    }
};
```

Keep the 365 days in the trigger equal to the retention setting below. Some shared hosts don't allow triggers. If yours doesn't, skip the migration and rely on read-only screens and backups.

## 5. Delete old records

The log holds personal data (names, IPs, what people did), so keep it only as long as you need it. In v5 the setting is `clean_after_days` in `config/activitylog.php` (default 365). Schedule the cleanup in `routes/console.php`:

```php
<?php

use Illuminate\Support\Facades\Schedule;

Schedule::command('activitylog:clean --force')->daily();
```

State the retention period in your privacy notice.

## v4 differences

- Trait: `Spatie\Activitylog\Traits\LogsActivity`. Options class: `Spatie\Activitylog\LogOptions`.
- `dontSubmitEmptyLogs()` instead of `dontLogEmptyChanges()`.
- Retention setting: `delete_records_older_than_days` instead of `clean_after_days`.
