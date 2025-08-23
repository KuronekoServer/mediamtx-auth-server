# MediaMTX HTTP Auth Server

[日本語版はこちら](README.ja.md)

Centralized HTTP auth server for MediaMTX. MediaMTX calls POST /auth with a JSON body. If the server returns 2xx, the request is accepted.

## Run

1) Install dependencies

```cmd
npm install
```

2) Start server (default port 8888)

```cmd
npm start
```

Health: http://localhost:8888/healthz
Reload policies at runtime: POST http://localhost:8888/reload

## Configure MediaMTX (http auth)

In each `*-mediamtx.yml`:

```yaml
authMethod: http
authHTTPAddress: http://127.0.0.1:8888/auth
```

Adjust host/port if the auth server runs elsewhere.

## Policies

Edit `policies.json` to define users, IP allowlists, and permissions.
- `user`: username; use `any` to match anonymous users
- `pass`: plaintext password (for demo). Replace with a proper method in production.
- `ips`: empty list means any IP. Otherwise exact IPs.
- `permissions`: list of { action, path }
  - action: publish|read|playback|api|metrics|pprof
  - path: "" means any; prefix with `~` to use a RegExp (e.g. `~^cam[0-9]+$`).

Reload changes with:

```cmd
curl -X POST http://localhost:8888/reload
```

## Notes
- This is a minimal reference. Consider hashing passwords and using a DB for production.
- `authHTTPExclude` in MediaMTX can skip actions like api/metrics/pprof.
