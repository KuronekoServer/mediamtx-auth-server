# MediaMTX Auth Server (Go + MySQL)

A hardened HTTP authentication server and administration dashboard for [MediaMTX](https://github.com/bluenviron/mediamtx). Implemented as a single Go binary backed by MySQL. MediaMTX forwards authentication requests to this server via the HTTP hooks interface.

## Features

- ✅ **Separate authentication domains** for MediaMTX clients and dashboard administrators
- ✅ **MySQL-backed** user, IP allowlist, publish denylist, and permission management
- ✅ **Browser dashboard** to create/update/delete MediaMTX credentials
- ✅ **Built-in auth log viewer** with filtering, pagination, CSV export, and pruning tools
- ✅ **CSRF/session protection** and strict HTTP security headers on every request
- ✅ **TOTP (RFC 6238) two-factor authentication** for admin accounts
- ✅ **Optional Redis auth cache** for high-throughput environments
- ✅ Docker / docker compose ready
- ✅ Configurable via `config.yaml` **or** environment variables (`.env`)
- ✅ Compatible with MediaMTX `authMethod: http`

## Requirements

**Docker (recommended)**
- Docker Engine 24+
- Docker Compose V2

**Binary only**
- Go 1.25+
- MySQL 8.0+
- Redis 7+ (optional)

## Quick start (Docker)

```bash
# 1. Prepare the configuration
cp .env.example .env
```

Edit `.env` and set at minimum:

| Variable | Description |
|---|---|
| `APP_DB_PASS` | MySQL password (also update `MYSQL_PASSWORD` in `docker-compose.yml`) |
| `APP_SESSION_SECRET` | Random string, 32+ bytes |
| `APP_REDIS_KEY_SECRET` | Random string, 32+ bytes |

```bash
# 2. Start the stack
docker compose up -d

# 3. Open the admin dashboard (first run: no users yet — create an admin first)
open http://localhost:8080/admin/
```

> Database migrations run automatically on startup. After the first boot, create an admin account from the dashboard.

## Running the binary directly

```bash
# Build
go build -o auth-server ./cmd/auth-server/

# Start with a config file
cp config.example.yaml config.yaml
# edit config.yaml
./auth-server -config config.yaml

# Start with environment variables only (no config.yaml needed)
export APP_DB_HOST=127.0.0.1 APP_DB_PASS=secret APP_SESSION_SECRET=...
./auth-server
```

## MediaMTX configuration

After the server is running, add the following to your MediaMTX configuration:

```yaml
authMethod: http
authHTTPAddress: http://<your-host>:8080/auth
```

## How MediaMTX integrates

MediaMTX sends `POST /auth` with a JSON body:

```json
{
  "user": "publisher01",
  "password": "secret",
  "ip": "192.168.0.10",
  "action": "publish",
  "path": "live/camera1"
}
```

| Status | Response | Meaning |
|---|---|---|
| `200` | `{"ok": true}` | Authenticated |
| `401` | `{"ok": false, "message": "..."}` | Invalid credentials |
| `403` | `{"ok": false, "message": "..."}` | Permission or IP denied |

## Admin dashboard

Accessible at `http://<host>:8080/admin/`.

All forms include CSRF token validation. HTTPS enforcement and session protection are also supported.

- Create, update, or delete MediaMTX user accounts
- Configure per-user IP allowlists (one IP per line; empty = allow all)
- Configure per-user publish deny IPs (one IP per line, optional)
- Maintain per-user permission sets (`action,path`). Prefix the path with `~` to treat it as a regular expression.
- Toggle anonymous login (allows username `any` or empty password)
- Manage admin accounts including password reset and **TOTP two-factor authentication**
- Inspect paginated auth logs, filter by user/status/action/time/gateway IP, export to CSV, and purge old entries
- Redis connection diagnostics

## Security posture

Applied on every request:

- `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`, and more
- Request body size limit and `Content-Type` validation
- HTTP-only / SameSite cookies and CSRF token validation
- Admin passwords hashed with bcrypt (automatic rehash on cost change)

For production, place the server behind an HTTPS reverse proxy (nginx, Caddy, etc.) and set `APP_REQUIRE_HTTPS=true`.

## Configuration reference

Settings are read from **`config.yaml`** and/or **environment variables**. Environment variables take precedence over YAML. Either source alone is sufficient.

| Env variable | YAML key | Default | Description |
|---|---|---|---|
| `APP_ADDR` | `server.addr` | `:8080` | Listen address |
| `APP_DB_HOST` | `db.host` | `127.0.0.1` | MySQL host |
| `APP_DB_PORT` | `db.port` | `3306` | MySQL port |
| `APP_DB_NAME` | `db.name` | — | Database name |
| `APP_DB_USER` | `db.user` | — | MySQL user |
| `APP_DB_PASS` | `db.pass` | — | MySQL password |
| `APP_SESSION_SECRET` | `admin.session_secret` | — | Session signing key (32+ bytes) |
| `APP_REQUIRE_HTTPS` | `admin.require_https` | `false` | Enforce HTTPS |
| `APP_COOKIE_LIFETIME` | `admin.cookie_lifetime` | `7200` | Session lifetime in seconds |
| `APP_OTP_ISSUER` | `admin.otp_issuer` | `MediaMTX Admin` | TOTP issuer name |
| `APP_REDIS_ENABLED` | `redis.enabled` | `false` | Enable Redis cache |
| `APP_REDIS_HOST` | `redis.host` | `127.0.0.1` | Redis host |
| `APP_REDIS_PASSWORD` | `redis.password` | — | Redis password |
| `APP_REDIS_AUTH_CACHE_TTL` | `redis.auth_cache_ttl` | `10` | Cache TTL in seconds |
| `APP_REDIS_KEY_SECRET` | `redis.key_secret` | — | HMAC secret for cache keys |
| `APP_LOG_LEVEL` | `logging.level` | `error` | `debug`/`info`/`warn`/`error` |

See [`.env.example`](.env.example) and [`config.example.yaml`](config.example.yaml) for the full list.

## Database schema

Migrations run automatically at startup. No manual setup is required.

| Table | Contents |
|---|---|
| `admin_users` | Admin accounts (bcrypt hash, TOTP secret) |
| `mediamtx_users` | MediaMTX user principals |
| `mediamtx_user_ips` | IP allowlist entries |
| `mediamtx_publish_denied_ips` | Publish-only denylist entries |
| `mediamtx_permissions` | Action/path permission rules (regex supported) |
| `auth_logs` | Audit trail of MediaMTX auth requests |

## Redis auth cache

Set `APP_REDIS_ENABLED=true` to cache successful auth decisions for `APP_REDIS_AUTH_CACHE_TTL` seconds.

- Failed decisions are never cached, so brute-force attempts cannot bloat the cache
- User edits in the admin dashboard immediately invalidate the affected cache entries
- Cache keys are `HMAC-SHA256(key_secret, username+password+ip+action+path)` — plaintext passwords are never stored in Redis
- Use the **Redis** page in the admin dashboard to verify the connection, PING, and read/write health

## Project layout

```
Dockerfile
docker-compose.yml
.env.example              # environment variable template
config.example.yaml       # YAML configuration template
cmd/
  auth-server/
    main.go               # entry point
internal/
  auth/                   # MediaMTX auth logic & handler
  admin/                  # dashboard services, handlers, middleware
  cache/                  # Redis cache
  config/                 # configuration loader
  db/                     # MySQL connection & migrations
  repository/             # DB access layer
  security/               # TOTP
  support/                # logger
public/
  assets/                 # CSS / JavaScript
templates/
  admin/                  # HTML templates
```

## Troubleshooting

- **`config.yaml not found` on startup**: Omit the `-config` flag or point it to a non-existent path — the server will fall back to defaults + environment variables.
- **Database connection fails**: Check `APP_DB_HOST` / `APP_DB_PASS`. With Docker, run `docker compose logs db` to inspect the healthcheck.
- **Too many log lines**: Set `APP_LOG_LEVEL=error` to suppress INFO/WARN/DEBUG output.
- **MediaMTX rejects requests**: Use the dashboard to review action/path permissions, IP allowlists, and publish denylists.
- **Cannot log in to the admin dashboard**: No admin account may exist yet. The `/admin/admins` page is accessible without a session on first run — use it to create the first account.

## License

Licensed under the MIT License. See the repository for details.
