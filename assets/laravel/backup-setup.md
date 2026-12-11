# Laravel backups with spatie/laravel-backup

Automatic, encrypted, off-site backups of the database and uploaded files, plus a restore checklist. A backup you have never restored is a hope, not a backup.

Checked against the package docs on 2026-12-11. v10 needs PHP 8.4 and Laravel 12 or newer. Older apps use v9 (PHP 8.2, Laravel 9 or newer), whose config keys are the same except where noted. The package doesn't run on Windows servers.

## 1. Install

```bash
composer require spatie/laravel-backup
php artisan vendor:publish --provider="Spatie\Backup\BackupServiceProvider" --tag=backup-config
```

## 2. Change these keys in config/backup.php

| Key | Set it to | Why |
|---|---|---|
| `backup.source.files.include` | `[storage_path('app')]` | Uploads live in `storage/app`. The code is in git, so it doesn't need backing up. |
| `backup.source.databases` | `[env('DB_CONNECTION', 'mysql')]` | The v10 default. Check it names your real connection. |
| `backup.destination.disks` | `['backups']` (an S3-compatible disk) | Never only `local`: a backup on the same server dies with the server. |
| `backup.password` | `env('BACKUP_ARCHIVE_PASSWORD')` | Encrypts the zip. Use a long random value and keep a copy in a password manager. |
| `backup.encryption` | `'default'` | AES-256 when available. v10 also accepts `'aes256'`; never `'none'`. |
| `notifications.mail.to` | an address someone reads | Failed backups need a human. |
| `monitor_backups` | the same disk as the destination | Defaults: alert when the newest backup is older than 1 day (`MaximumAgeInDays`) or the backups use more than 5000 MB (`MaximumStorageInMegabytes`). |
| `cleanup.default_strategy` | shorter `keep_*` values if needed | Defaults keep every backup for 7 days, then daily for 16 days, weekly for 8 weeks, monthly for 4 months, and yearly for 2 years. Deleted personal data lives on in backups until they rotate out, so state this period in your privacy notice (UU PDP). |

Add the disk in `config/filesystems.php` with its own bucket and its own access key, used only for backups (Amazon S3, Cloudflare R2, Backblaze B2, or another S3-compatible store):

```php
'backups' => [
    'driver' => 's3',
    'key' => env('BACKUP_S3_KEY'),
    'secret' => env('BACKUP_S3_SECRET'),
    'region' => env('BACKUP_S3_REGION', 'auto'),
    'bucket' => env('BACKUP_S3_BUCKET'),
    'endpoint' => env('BACKUP_S3_ENDPOINT'),
    'throw' => true,
],
```

Turn on versioning or object lock for that bucket if the provider offers it, so someone who takes over the server can't wipe the backups too.

If `mysqldump` (or `pg_dump`) isn't on the server's PATH, which happens on some shared hosts, set the binary path in the connection's `dump` options in `config/database.php`, as the package docs describe, or ask the host.

## 3. Schedule it

In `routes/console.php`:

```php
<?php

use Illuminate\Support\Facades\Schedule;

Schedule::command('backup:clean')->daily()->at('01:00');
Schedule::command('backup:run')->daily()->at('01:30');
Schedule::command('backup:monitor')->daily()->at('03:00');
```

The scheduler needs one cron entry on the server (on cPanel: Cron Jobs):

```
* * * * * cd /path/to/app && php artisan schedule:run >> /dev/null 2>&1
```

## 4. Check that it works

```bash
php artisan backup:run      # make one now
php artisan backup:list     # see it on the off-site disk
php artisan backup:monitor  # health check, sends a notice if something is wrong
```

## 5. Restore checklist

Do a test restore every 3 months, after big changes, and when you change hosts. Restore to a separate machine or a fresh server, never over production.

- [ ] Download the newest backup from the off-site disk.
- [ ] Unzip it with the archive password from the password manager.
- [ ] Create an empty database and import the SQL file from the `db-dumps` folder.
- [ ] Copy the files back into `storage/app`.
- [ ] Deploy the code from git at a matching commit and run `composer install --no-dev`.
- [ ] Write `.env` with the production `APP_KEY` from the password manager. Without the same key, encrypted columns can't be read. Keep it outside the backup zip, so one leak doesn't expose both.
- [ ] Run `php artisan migrate:status` and check that every migration shows as run.
- [ ] Log in with a test account, open a few records, and open an uploaded file.
- [ ] Write down how long it took and what went wrong, and fix this checklist.
- [ ] Delete the restored copy when you are done, because it holds personal data.

Security notes: backups hold every customer's data, so they need the same care as production. Keep them encrypted, off the server, behind their own credentials, and deleted on a schedule you can explain.
