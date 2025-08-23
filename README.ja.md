# MediaMTX HTTP 認証サーバー

MediaMTX 用の集中型 HTTP 認証サーバーです。MediaMTX は JSON ボディを付けて `/auth` に POST を行い、サーバーが 2xx を返せば認証成功となります。

## 実行方法

1) 依存関係のインストール

```cmd
npm install
```

2) サーバー起動（デフォルト: ポート 8888）

```cmd
npm start
```

ヘルスチェック: http://localhost:8888/healthz  
ポリシーのリロード: POST http://localhost:8888/reload

## MediaMTX 側の設定（HTTP 認証）

各 `*-mediamtx.yml` に以下を設定します:

```yaml
authMethod: http
authHTTPAddress: http://127.0.0.1:8888/auth
```

認証サーバーが別ホストで動作する場合は、ホスト名やポートを適宜変更してください。

## ポリシー管理

`policies.json` を編集して、ユーザー、IP 許可リスト、パスやアクションごとの権限を定義します。
- `user`: ユーザー名。匿名ユーザーを許可する場合は `any`
- `pass`: 平文パスワード（デモ用）。本番では適切な方式に置き換えてください
- `ips`: 空配列は「どの IP でも可」。指定した場合は完全一致
- `permissions`: { action, path } の配列
  - action: publish|read|playback|api|metrics|pprof
  - path: 空文字は「全て許可」。`~` で始めると正規表現（例: `~^cam[0-9]+$`）

変更を反映するには:

```cmd
curl -X POST http://localhost:8888/reload
```

## 注意事項
- 本リポジトリの実装は最小限のリファレンスです。本番運用ではパスワードのハッシュ化やデータベースの利用、ネットワーク制御、監査ログの整備などをご検討ください。
- MediaMTX の `authHTTPExclude` を使うと、api/metrics/pprof などのアクションを認証対象外にできます。
