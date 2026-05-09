package main

import (
	"flag"
	"html/template"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/admin"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/auth"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/cache"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/config"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/db"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/gorilla/sessions"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "設定ファイルのパス")
	flag.Parse()

	// 設定読み込み
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("設定ファイルの読み込みに失敗しました: %v", err)
	}

	// ロガー初期化
	logger := support.NewLogger(cfg.Logging.Level)

	// データベース接続
	database, err := db.Open(&cfg.DB)
	if err != nil {
		logger.Error("データベース接続に失敗しました", "error", err.Error())
		os.Exit(1)
	}
	defer database.Close()

	// マイグレーション
	if err := db.Migrate(database); err != nil {
		logger.Error("データベースマイグレーションに失敗しました", "error", err.Error())
		os.Exit(1)
	}
	logger.Info("データベースマイグレーション完了")

	// リポジトリ初期化
	userRepo := repository.NewUserRepository(database)
	ipRepo := repository.NewAllowedIPRepository(database)
	permRepo := repository.NewPermissionRepository(database)
	publishDeniedRepo := repository.NewPublishDeniedIPRepository(database)
	authLogRepo := repository.NewAuthLogRepository(database)
	adminUserRepo := repository.NewAdminUserRepository(database)

	// Redis キャッシュ
	authCache := cache.NewRedisAuthCache(cfg, logger)

	// セッションストア
	sessionStore := sessions.NewCookieStore([]byte(cfg.Admin.SessionSecret))
	sessionStore.Options = &sessions.Options{
		Path:     "/admin",
		MaxAge:   cfg.Admin.CookieLifetime,
		HttpOnly: true,
		Secure:   cfg.Admin.RequireHTTPS,
		SameSite: http.SameSiteLaxMode,
	}
	admin.SetSessionStore(sessionStore)

	// テンプレート読み込み
	funcMap := template.FuncMap{
		"derefStr": func(s *string) string {
			if s == nil {
				return ""
			}
			return *s
		},
		"inc": func(i int) int { return i + 1 },
		"dec": func(i int) int { return i - 1 },
	}
	tmpl, err := template.New("").Funcs(funcMap).ParseGlob("templates/admin/*.html")
	if err != nil {
		logger.Error("テンプレートの読み込みに失敗しました", "error", err.Error())
		os.Exit(1)
	}

	// Auth ハンドラー
	authSvc := auth.NewService(userRepo, ipRepo, permRepo, publishDeniedRepo, authLogRepo, logger, authCache)
	authHandler := auth.NewHandler(authSvc, authLogRepo, logger, cfg.Security.MaxPayloadBytes)

	// Admin ハンドラー
	adminHandler := admin.NewHandler(
		cfg, userRepo, ipRepo, permRepo, publishDeniedRepo,
		authLogRepo, adminUserRepo, authCache, logger, tmpl,
	)

	// ルーター設定
	r := chi.NewRouter()

	// セキュリティヘッダー
	r.Use(middleware.RequestID)
	r.Use(securityHeaders(cfg))
	r.Use(middleware.Recoverer)

	// 静的ファイル
	r.Handle("/assets/*", http.StripPrefix("/assets/", http.FileServer(http.Dir("public/assets"))))

	// 認証 API
	r.Post("/auth", authHandler.ServeHTTP)

	// 管理画面
	r.Route("/admin", func(r chi.Router) {
		adminHandler.RegisterRoutes(r)
	})

	// リダイレクト /admin → /admin/
	r.Get("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})

	logger.Info("サーバーを起動します", "addr", cfg.Server.Addr)

	// 30 日超過の認証ログを毎日自動削除
	go func() {
		for {
			threshold := time.Now().AddDate(0, 0, -30)
			if n, err := authLogRepo.PruneOlderThan(threshold); err != nil {
				logger.Error("自動ログ削除失敗", "error", err.Error())
			} else if n > 0 {
				logger.Info("古い認証ログを自動削除しました", "count", n)
			}
			time.Sleep(24 * time.Hour)
		}
	}()

	if err := http.ListenAndServe(cfg.Server.Addr, r); err != nil {
		logger.Error("サーバーが停止しました", "error", err.Error())
		os.Exit(1)
	}
}

// securityHeaders はセキュリティヘッダーを付与するミドルウェアです。
func securityHeaders(cfg *config.Config) func(http.Handler) http.Handler {
	csp := cfg.Security.ContentSecurityPolicy
	if csp == "" {
		csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-XSS-Protection", "1; mode=block")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			w.Header().Set("Content-Security-Policy", csp)
			if cfg.Admin.RequireHTTPS {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}
