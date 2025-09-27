# MediaMTX 認証サーバー (PHP + MariaDB)

レンタルサーバー環境を想定した PHP 製の MediaMTX 向け HTTP 認証サーバーです。MariaDB にユーザー情報・許可 IP・権限を保存し、ブラウザの管理ダッシュボードから一元管理できます。

## 特長

- ✅ MediaMTX 用認証と管理者ログインを完全分離
- ✅ MariaDB による堅牢なユーザー・権限ストア
- ✅ ブラウザ管理画面でユーザー、IP、権限を編集
- ✅ 全エンドポイントで CSRF / セッション保護とセキュリティヘッダーを適用
- ✅ `setup.php` でレンタルサーバーでも簡単初期設定
- ✅ MediaMTX の `authMethod: http` と互換

## 必要要件

- PHP 8.1 以上
  - 有効化必須: `pdo_mysql`, `mbstring`
  - 推奨: `openssl`
- MariaDB 10.5 以上（または MySQL 8 以上）
- PHP が動作する Web サーバー (Apache, nginx+PHP-FPM 等)

## セットアップ手順

1. 本リポジトリ一式をサーバーへ配置します。
2. ブラウザで [`setup.php`](setup.php) にアクセスし、ウィザードに従って以下を入力します。
   - MariaDB 接続情報
   - 初期管理者ユーザー（12文字以上のパスワード）
   - 必要に応じて HTTPS 強制設定
3. `config.php` が生成され、DB スキーマと管理者アカウントが作成されます。
4. `public/admin/login.php` にアクセスし、管理画面へログインして MediaMTX ユーザーを登録します。
5. MediaMTX の設定に以下を追加します。

```yaml
authMethod: http
authHTTPAddress: https://<your-domain>/public/auth.php
```

> 手動設定する場合は `config.example.php` を `config.php` にコピーして編集し、その後 `setup.php` を実行してテーブルと管理者を作成してください。セットアップ完了後は `setup.php` へのアクセスを制限するか削除してください。

## MediaMTX との連携

MediaMTX は `/public/auth.php` に JSON を POST します。

```json
{
  "user": "publisher01",
  "password": "secret",
  "ip": "192.168.0.10",
  "action": "publish",
  "path": "live/camera1"
}
```

- `200 {"ok": true}` : 認証成功
- `401 {"ok": false, "message": "unauthorized"}` : ユーザー / パスワード不一致
- `403 {"ok": false, "message": "permission denied"}` : 権限または IP 拒否

## 管理ダッシュボード

`public/admin/login.php` からアクセスできます。

- MediaMTX ユーザーの作成 / 更新 / 削除
- IP 許可リスト（1 行 1 IP、空欄で制限なし）
- 権限設定 (`action,path`)。`path` 先頭に `~` を付けると正規表現マッチになります。
- 匿名アクセスを許可すると、ユーザー名 `any` または空文字でパスワード無し認証が可能。

全フォームで CSRF トークン検証を行い、HTTPS 強制やセッション指紋によるハイジャック対策も備えています。

## セキュリティ設計

共通セキュリティガード (`Security` クラス) を各エンドポイントで実行し、以下を担保します。

- Strict-Transport-Security, Content-Security-Policy, X-Frame-Options などのヘッダー
- リクエストボディサイズの制限と Content-Type チェック
- HTTP-only / SameSite Cookie、セッション固定化対策、CSRF 検証

本番運用では HTTPS を必ず有効化し、`setup.php` で「HTTPS のみに制限」をオンにしてください。

## Apache (.htaccess) セキュリティ

ルートディレクトリに `.htaccess` を同梱しており、以下の対策を自動適用します。

- 既存の `config.php` を検出した場合は `setup.php` へのアクセスを 403 で遮断
- `src/`, `templates/`, `nodejs/` などバックエンド用ディレクトリの直接参照を禁止
- `config.php` やドットファイルのダウンロード防止、ディレクトリ一覧の無効化
- `public/` 配下を実質的なドキュメントルートとして扱うリライトルール
- 主要なセキュリティヘッダー (X-Frame-Options, X-Content-Type-Options など) を mod_headers で補完

Apache で運用する場合は `mod_rewrite` と `mod_headers` を有効化してください。セットアップを再実行する必要がある際は `config.php` を一時的にリネームするか、`.htaccess` 内の `setup.php` ブロックをコメントアウトしてからアクセスしてください。

## データベーススキーマ

- `admin_users` : 管理者アカウント (bcrypt ハッシュ)
- `mediamtx_users` : MediaMTX 用ユーザー
- `mediamtx_user_ips` : IP 許可リスト
- `mediamtx_permissions` : アクション・パス権限 (正規表現対応)

## ディレクトリ構成

```
bootstrap.php            # 共通ブートストラップ
config.example.php        # 設定ファイルサンプル
public/
  auth.php                # MediaMTX 認証エンドポイント
  admin/                  # 管理画面
setup.php                 # 初期セットアップウィザード
src/
  Database/               # PDO ラッパー & スキーマ管理
  Repositories/           # 永続化層
  Security/               # セキュリティガード
  Services/               # ドメインサービス
templates/                # 管理画面レイアウト
nodejs/                   # 旧 Node.js 版 (参考)
```

## 旧 Node.js 実装

初期の Node.js 版は `nodejs/` 配下に残しています。

```cmd
cd nodejs
npm install
npm start
```

## トラブルシューティング

- **500 エラーが返る**: PHP のエラーログを確認してください (ログにはタイムスタンプ付きで出力されます)。
- **config.php を書き込めない**: Web サーバーの書き込み権限を確認し、必要であれば手動でファイルを設置してください。
- **MediaMTX 側で拒否される**: ダッシュボードで action/path や IP 許可リストを再確認してください。

## ライセンス

MIT License
