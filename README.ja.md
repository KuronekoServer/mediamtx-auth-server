# MediaMTX 認証サーバー (Go + MySQL)

[MediaMTX](https://github.com/bluenviron/mediamtx) 向けの HTTP 認証サーバーです。Go 製のシングルバイナリで動作し、MySQL にユーザー情報・許可 IP・権限を保存、ブラウザの管理ダッシュボードから一元管理できます。Docker による起動にも対応しています。

## 特長

- ✅ **MediaMTX クライアントと管理者認証を分離**して安全に運用
- ✅ **MySQL ベース**のユーザー / 許可 IP / publish 拒否 IP / 権限管理
- ✅ **ブラウザ管理ダッシュボード**でアカウントの作成・編集・削除が可能
- ✅ **フィルタ・ページング・CSV エクスポート対応の監査ログビューア**を内蔵
- ✅ 全リクエストで **CSRF / セッション保護と強固なセキュリティヘッダー** を適用
- ✅ **TOTP (RFC 6238) による管理者二要素認証**に対応
- ✅ **Redis 認証キャッシュ**（任意）による高スループット対応
- ✅ **Docker / docker compose** で即起動
- ✅ `config.yaml` または **環境変数 (`.env`)** で設定可能
- ✅ MediaMTX `authMethod: http` と互換

## 必要要件

**Docker で起動する場合（推奨）**
- Docker Engine 24 以上
- Docker Compose V2

**バイナリを直接実行する場合**
- Go 1.25 以上
- MySQL 8.0 以上
- Redis 7 以上（任意）

## クイックスタート（Docker）

```bash
# 1. 設定ファイルを準備
cp .env.example .env
```

`.env` を開いて少なくとも以下を変更してください：

| 環境変数 | 説明 |
|---|---|
| `APP_DB_PASS` | MySQL パスワード（`docker-compose.yml` の `MYSQL_PASSWORD` とも揃える） |
| `APP_SESSION_SECRET` | 32 バイト以上のランダム文字列 |
| `APP_REDIS_KEY_SECRET` | 32 バイト以上のランダム文字列 |

```bash
# 2. 起動
docker compose up -d

# 3. 管理画面へアクセス（初回はユーザーなし — 管理者を先に作成）
open http://localhost:8080/admin/
```

> 起動時にデータベースのマイグレーションが自動実行されます。初回起動後に管理画面から管理者アカウントを作成してください。

## バイナリを直接実行する場合

```bash
# ビルド
go build -o auth-server ./cmd/auth-server/

# 設定ファイルで起動
cp config.example.yaml config.yaml
# config.yaml を編集する
./auth-server -config config.yaml

# 環境変数のみで起動（config.yaml 不要）
export APP_DB_HOST=127.0.0.1 APP_DB_PASS=secret APP_SESSION_SECRET=...
./auth-server
```

## MediaMTX の設定

サーバー起動後、MediaMTX 側に以下を追加します：

```yaml
authMethod: http
authHTTPAddress: http://<your-host>:8080/auth
```

## MediaMTX との連携

MediaMTX は `POST /auth` に JSON を送信します。

```json
{
  "user": "publisher01",
  "password": "secret",
  "ip": "192.168.0.10",
  "action": "publish",
  "path": "live/camera1"
}
```

| ステータス | レスポンス | 意味 |
|---|---|---|
| `200` | `{"ok": true}` | 認証成功 |
| `401` | `{"ok": false, "message": "..."} ` | ユーザー / パスワード不一致 |
| `403` | `{"ok": false, "message": "..."}` | 権限または IP 拒否 |

## 管理ダッシュボード

`http://<host>:8080/admin/` からアクセスできます。

全フォームで CSRF トークン検証を行い、HTTPS 強制やセッション保護も備えています。

- MediaMTX ユーザーアカウントの作成・更新・削除
- ユーザーごとの IP 許可リスト管理（1 行 1 IP、任意、空欄の場合はすべて許可）
- ユーザーごとの publish 拒否 IP 管理（1 行 1 IP、任意）
- `action,path` 単位の権限設定（`~` プレフィックスでパスを正規表現として扱う）
- 匿名ログイン（ユーザー名 `any` またはパスワード空）の有効化切り替え
- 管理者アカウントの作成・パスワードリセット・**TOTP 二要素認証**設定
- 監査ログのページング表示、ユーザー / ステータス / Action / 時刻 / ゲートウェイ IP フィルタ、CSV エクスポート、古いログの削除
- Redis 接続診断

## セキュリティ設計

全リクエストで以下を適用します。

- `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy` などのレスポンスヘッダー
- リクエストボディサイズ制限と `Content-Type` 検証
- HTTP-only / SameSite Cookie、CSRF トークン検証
- 管理者パスワードは bcrypt でハッシュ化（コスト変更時に自動再ハッシュ）

本番運用では必ず HTTPS リバースプロキシ（nginx, Caddy など）の背後に置き、`APP_REQUIRE_HTTPS=true` を設定してください。

## 設定リファレンス

設定は **`config.yaml`** または **環境変数** で行います。環境変数は YAML の値を上書きします。どちらか一方のみでも動作します。

| 環境変数 | YAML キー | デフォルト | 説明 |
|---|---|---|---|
| `APP_ADDR` | `server.addr` | `:8080` | リッスンアドレス |
| `APP_DB_HOST` | `db.host` | `127.0.0.1` | MySQL ホスト |
| `APP_DB_PORT` | `db.port` | `3306` | MySQL ポート |
| `APP_DB_NAME` | `db.name` | — | データベース名 |
| `APP_DB_USER` | `db.user` | — | MySQL ユーザー |
| `APP_DB_PASS` | `db.pass` | — | MySQL パスワード |
| `APP_SESSION_SECRET` | `admin.session_secret` | — | セッション署名キー (32 バイト以上) |
| `APP_REQUIRE_HTTPS` | `admin.require_https` | `false` | HTTPS 強制 |
| `APP_COOKIE_LIFETIME` | `admin.cookie_lifetime` | `7200` | セッション有効秒 |
| `APP_OTP_ISSUER` | `admin.otp_issuer` | `MediaMTX Admin` | TOTP 発行者名 |
| `APP_REDIS_ENABLED` | `redis.enabled` | `false` | Redis 有効化 |
| `APP_REDIS_HOST` | `redis.host` | `127.0.0.1` | Redis ホスト |
| `APP_REDIS_PASSWORD` | `redis.password` | — | Redis パスワード |
| `APP_REDIS_AUTH_CACHE_TTL` | `redis.auth_cache_ttl` | `10` | キャッシュ TTL 秒 |
| `APP_REDIS_KEY_SECRET` | `redis.key_secret` | — | キャッシュキー HMAC シークレット |
| `APP_LOG_LEVEL` | `logging.level` | `error` | `debug`/`info`/`warn`/`error` |

全項目は [`.env.example`](.env.example) と [`config.example.yaml`](config.example.yaml) を参照してください。

## データベーススキーマ

起動時に自動でマイグレーションが実行されます。手動操作は不要です。

| テーブル | 内容 |
|---|---|
| `admin_users` | 管理者アカウント（bcrypt ハッシュ、TOTP シークレット） |
| `mediamtx_users` | MediaMTX 用ユーザー |
| `mediamtx_user_ips` | IP 許可リスト |
| `mediamtx_publish_denied_ips` | publish 専用の拒否 IP リスト |
| `mediamtx_permissions` | アクション・パス権限（正規表現対応） |
| `auth_logs` | MediaMTX 認証リクエストの監査ログ |

## Redis 認証キャッシュ

`APP_REDIS_ENABLED=true` にすると、MediaMTX 認証の成功結果を `APP_REDIS_AUTH_CACHE_TTL` 秒間キャッシュします。

- 失敗結果はキャッシュしないため、ランダム認証試行でキャッシュが膨らみにくい
- 管理画面でユーザーを変更した際にキャッシュバージョンを即時無効化
- キャッシュキーは `HMAC-SHA256(key_secret, username+password+ip+action+path)` — Redis 上にパスワードを平文保存しない
- 管理画面の **Redis 確認** ページで接続・PING・読み書きを診断できる

## ディレクトリ構成

```
Dockerfile
docker-compose.yml
.env.example              # 環境変数設定例
config.example.yaml       # YAML 設定ファイルのサンプル
cmd/
  auth-server/
    main.go               # エントリポイント
internal/
  auth/                   # MediaMTX 認証ロジック・ハンドラー
  admin/                  # 管理画面サービス・ハンドラー・ミドルウェア
  cache/                  # Redis キャッシュ
  config/                 # 設定読み込み
  db/                     # MySQL 接続・マイグレーション
  repository/             # DB アクセス層
  security/               # TOTP
  support/                # ロガー
public/
  assets/                 # CSS / JavaScript
templates/
  admin/                  # HTML テンプレート
```

## トラブルシューティング

- **起動時に `config.yaml が見つかりません` エラー**: 環境変数のみで起動する場合は `-config` フラグを省略するか、存在しないパスを指定してください（自動でデフォルト値＋環境変数にフォールバックします）。
- **データベース接続に失敗する**: `APP_DB_HOST` / `APP_DB_PASS` を確認してください。Docker 使用時は `docker compose logs db` でヘルスチェックを確認してください。
- **認証ログが多すぎる**: `APP_LOG_LEVEL=error` に設定すると INFO/WARN/DEBUG を抑制できます。
- **MediaMTX 側で拒否される**: 管理画面で action/path、IP 許可リスト、publish 拒否 IP を再確認してください。
- **管理画面に管理者でログインできない**: 管理者アカウントが未作成の可能性があります。管理画面の `/admin/admins` から作成してください（初回はセッションなしでもアクセス可能）。

## ライセンス

MIT License
