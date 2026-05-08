# MediaMTX Auth Server (PHP + MariaDB)

A hardened HTTP authentication server and administration dashboard for [MediaMTX](https://github.com/bluenviron/mediamtx), built for shared hosting environments that provide PHP and MariaDB. MediaMTX forwards authentication requests to this server via the HTTP hooks interface.

## Features

- ✅ **Separate authentication domains** for MediaMTX clients and dashboard administrators
- ✅ **MariaDB-backed** user, IP allowlist, publish denylist, and permission management
- ✅ **Browser dashboard** to create/update/delete MediaMTX credentials
- ✅ **Built-in auth log viewer** with filtering, pagination, CSV export, and pruning tools
- ✅ **CSRF/session protection** and strict HTTP security headers on every request
- ✅ Step-by-step **`setup.php` installer** for rental/shared servers
- ✅ Compatible with MediaMTX `authMethod: http`

## Requirements

- PHP 8.1 or newer with the following extensions enabled:
  - `pdo_mysql`
  - `mbstring`
  - `openssl` (recommended for secure randomness)
- MariaDB 10.5+ (or MySQL 8+) with an account that can create tables
- Web server capable of running PHP (Apache, nginx + PHP-FPM, etc.)

## Quick start

1. **Upload the repository** to your hosting space.
2. Visit [`setup.php`](setup.php) from your browser.
   - Enter the MariaDB connection parameters supplied by your host.
   - Provide an initial administrator username/password (min 12 characters).
   - The script will create `config.php`, build the schema, and insert the admin user.
3. Log in to `public/admin/login.php` with the admin credentials and create MediaMTX users.
4. Point MediaMTX to the new endpoint:

```yaml
authMethod: http
authHTTPAddress: https://<your-domain>/public/auth.php
```

> ℹ️ For manual configuration, copy `config.example.php` to `config.php` and edit the values. Then run `setup.php` to create the tables and admin user. After installation, restrict access to or remove `setup.php`.

## How MediaMTX integrates

MediaMTX sends POST requests to `/public/auth.php` with a JSON body:

```json
{
  "user": "publisher01",
  "password": "secret",
  "ip": "192.168.0.10",
  "action": "publish",
  "path": "live/camera1"
}
```

Responses:

- `200 {"ok": true}` → allow the request
- `401 {"ok": false, "message": "unauthorized"}` → invalid credentials
- `403 {"ok": false, "message": "permission denied"}` → permission/IP rejection
- Other 4xx/5xx codes signal rejected/failed processing

## Admin dashboard

Accessible at `public/admin/login.php`:

- Create, update, or delete MediaMTX user accounts
- Configure per-user IP allowlists (one IP per line, optional)
- Configure per-user publish deny IPs (one IP per line, optional)
- Maintain per-user permission sets (`action,path`). Prefix the path with `~` to treat it as a regular expression.
- Toggle anonymous login support (allows empty username/`any` without password)
- Inspect paginated MediaMTX auth attempts, filter by user/status/action/time/server IP, export to CSV, and purge old entries

All dashboard actions require valid CSRF tokens, HTTPS can be enforced, and sessions are fingerprinted to mitigate hijacking.

## Security posture

Every entry point calls a shared `Security` guard chain that:

- Applies HSTS, CSP, X-Frame-Options, Referrer-Policy, and more
- Enforces payload size limits and media types
- Manages secure, HTTP-only, same-site cookies
- Protects against CSRF, session fixation, and mixed-origin submissions

For production, serve the dashboard strictly over HTTPS (`setup.php` provides a checkbox to enforce this).

## Apache (.htaccess) hardening

The repository now ships with a root-level `.htaccess` tailored for shared Apache hosting. It provides:

- Automatic 403 blocking of `setup.php` once `config.php` is present
- Direct access denial for `src/`, `templates/`, `nodejs/`, and other non-public directories
- Protection of configuration/doc files (`config.php`, `.env`, README, etc.) and disables directory listings
- A rewrite shim that treats `public/` as the effective document root
- Backup security headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)

Enable `mod_rewrite` and `mod_headers` on Apache to activate these rules. If you ever need to rerun the installer, temporarily rename `config.php` or comment out the `setup.php` block inside `.htaccess` before visiting the script.

## Database schema

Tables created in MariaDB:

- `admin_users` — dashboard accounts (bcrypt password hashes)
- `mediamtx_users` — MediaMTX principals
- `mediamtx_user_ips` — optional allowlist entries
- `mediamtx_publish_denied_ips` — optional publish-only denylist entries
- `mediamtx_permissions` — action/path rules (with regex toggle)
- `auth_logs` — audit trail of MediaMTX authentication attempts

## Redis auth cache

If Redis is available, set `redis.enabled` to `true` in `config.php`. The PHP implementation uses a small built-in Redis socket client for the few commands it needs, so `phpredis` is not required. Successful MediaMTX auth decisions are cached for `redis.auth_cache_ttl` seconds using compact Redis values; failed attempts are not cached, so hostile random credentials cannot grow the cache aggressively. User edits in the admin dashboard invalidate the cache version immediately.

After enabling Redis, open `public/admin/redis.php` from the dashboard to verify the socket client, connection, PING response, and temporary key read/write checks.

## Project layout

```
bootstrap.php            # shared bootstrap (config, logger, security)
config.example.php        # sample configuration
public/
  auth.php                # MediaMTX HTTP auth endpoint
  admin/                  # dashboard controllers & assets
setup.php                 # guided installer
src/
  Database/               # PDO wrapper & schema manager
  Repositories/           # DB access layers
  Security/               # request guards & CSRF helpers
  Services/               # domain services (auth/dashboard)
templates/                # dashboard layouts
nodejs/                   # legacy Node.js reference implementation
```

## Legacy Node.js implementation

The original Node.js auth server is preserved under `nodejs/`. To use it instead:

```cmd
cd nodejs
npm install
npm start
```

## Troubleshooting

- **500 internal error:** Inspect your PHP error log; most failures are logged with timestamps.
- **Too many successful auth log lines:** Set `logging.level` to `error` in `config.php` to suppress INFO/WARN/DEBUG and keep error-only output.
- **Unable to write `config.php`:** Confirm the web server has write permission to the project directory, or create the file manually from `config.example.php`.
- **MediaMTX rejects requests:** Use the dashboard to verify the action/path combination, IP allowlist, and publish denylist.

## License

Licensed under the MIT License. See the repository for details.
