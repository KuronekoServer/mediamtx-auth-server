# ─────────────────────────────────────────────
# ビルドステージ
# ─────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

WORKDIR /build

# 依存関係を先にキャッシュ
COPY go.mod go.sum ./
RUN go mod download

# ソースコードをコピー
COPY cmd/     cmd/
COPY internal/ internal/

# CGO 無効の静的バイナリを生成
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o auth-server ./cmd/auth-server/

# ─────────────────────────────────────────────
# 実行ステージ
# ─────────────────────────────────────────────
FROM alpine:3.21

# タイムゾーン・CA 証明書
RUN apk add --no-cache tzdata ca-certificates \
    && cp /usr/share/zoneinfo/Asia/Tokyo /etc/localtime \
    && echo "Asia/Tokyo" > /etc/timezone \
    && apk del tzdata

WORKDIR /app

# バイナリ
COPY --from=builder /build/auth-server ./auth-server

# 静的アセット・テンプレート（実行時に必要）
COPY public/assets/ ./public/assets/
COPY templates/     ./templates/

# 非 root ユーザーで実行
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser

EXPOSE 8080

ENTRYPOINT ["./auth-server"]
# config.yaml が存在しない場合は環境変数のみで動作します
CMD []
