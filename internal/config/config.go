package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config はアプリケーション全体の設定を保持します。
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	DB       DBConfig       `yaml:"db"`
	Admin    AdminConfig    `yaml:"admin"`
	Security SecurityConfig `yaml:"security"`
	Redis    RedisConfig    `yaml:"redis"`
	Logging  LoggingConfig  `yaml:"logging"`
}

type ServerConfig struct {
	Addr string `yaml:"addr"`
}

type DBConfig struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	Name         string `yaml:"name"`
	User         string `yaml:"user"`
	Pass         string `yaml:"pass"`
	Charset      string `yaml:"charset"`
	MaxOpenConns int    `yaml:"max_open_conns"`
	MaxIdleConns int    `yaml:"max_idle_conns"`
	// ConnMaxLifetimeSec: 0 = 無制限
	ConnMaxLifetimeSec int `yaml:"conn_max_lifetime_sec"`
	// ConnMaxIdleTimeSec: 0 = 無制限
	ConnMaxIdleTimeSec int `yaml:"conn_max_idle_time_sec"`
}

type AdminConfig struct {
	SessionName    string `yaml:"session_name"`
	SessionSecret  string `yaml:"session_secret"`
	RequireHTTPS   bool   `yaml:"require_https"`
	CookieLifetime int    `yaml:"cookie_lifetime"`
	OTPIssuer      string `yaml:"otp_issuer"`
}

type SecurityConfig struct {
	AllowedAdminOrigins   []string `yaml:"allowed_admin_origins"`
	MaxPayloadBytes       int64    `yaml:"max_payload_bytes"`
	ContentSecurityPolicy string   `yaml:"content_security_policy"`
}

type RedisConfig struct {
	Enabled      bool    `yaml:"enabled"`
	Host         string  `yaml:"host"`
	Port         int     `yaml:"port"`
	Timeout      float64 `yaml:"timeout"`
	Database     int     `yaml:"database"`
	Username     string  `yaml:"username"`
	Password     string  `yaml:"password"`
	Prefix       string  `yaml:"prefix"`
	AuthCacheTTL int     `yaml:"auth_cache_ttl"`
	KeySecret    string  `yaml:"key_secret"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
}

// Load はYAMLファイルから設定を読み込み、デフォルト値・環境変数を適用します。
// ファイルが存在しない場合はデフォルト値と環境変数のみで設定を構築します。
func Load(path string) (*Config, error) {
	var cfg Config

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("設定ファイルの読み込みに失敗しました: %w", err)
		}
		// ファイルが存在しない場合はデフォルト値+環境変数で動作
	} else {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("設定ファイルの解析に失敗しました: %w", err)
		}
	}

	applyDefaults(&cfg)
	applyEnvOverrides(&cfg)
	return &cfg, nil
}

// applyEnvOverrides は環境変数で設定値を上書きします。
// 環境変数が空文字の場合は上書きしません。
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("APP_ADDR"); v != "" {
		cfg.Server.Addr = v
	}

	if v := os.Getenv("APP_DB_HOST"); v != "" {
		cfg.DB.Host = v
	}
	if v := os.Getenv("APP_DB_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DB.Port = n
		}
	}
	if v := os.Getenv("APP_DB_NAME"); v != "" {
		cfg.DB.Name = v
	}
	if v := os.Getenv("APP_DB_USER"); v != "" {
		cfg.DB.User = v
	}
	if v := os.Getenv("APP_DB_PASS"); v != "" {
		cfg.DB.Pass = v
	}
	if v := os.Getenv("APP_DB_CHARSET"); v != "" {
		cfg.DB.Charset = v
	}
	if v := os.Getenv("APP_DB_MAX_OPEN_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DB.MaxOpenConns = n
		}
	}
	if v := os.Getenv("APP_DB_MAX_IDLE_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DB.MaxIdleConns = n
		}
	}
	if v := os.Getenv("APP_DB_CONN_MAX_LIFETIME_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DB.ConnMaxLifetimeSec = n
		}
	}
	if v := os.Getenv("APP_DB_CONN_MAX_IDLE_TIME_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DB.ConnMaxIdleTimeSec = n
		}
	}
	if v := os.Getenv("APP_SESSION_NAME"); v != "" {
		cfg.Admin.SessionName = v
	}
	if v := os.Getenv("APP_SESSION_SECRET"); v != "" {
		cfg.Admin.SessionSecret = v
	}
	if v := os.Getenv("APP_REQUIRE_HTTPS"); v != "" {
		cfg.Admin.RequireHTTPS = strings.ToLower(v) == "true" || v == "1"
	}
	if v := os.Getenv("APP_COOKIE_LIFETIME"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Admin.CookieLifetime = n
		}
	}
	if v := os.Getenv("APP_OTP_ISSUER"); v != "" {
		cfg.Admin.OTPIssuer = v
	}

	if v := os.Getenv("APP_MAX_PAYLOAD_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.Security.MaxPayloadBytes = n
		}
	}
	if v := os.Getenv("APP_CSP"); v != "" {
		cfg.Security.ContentSecurityPolicy = v
	}

	if v := os.Getenv("APP_REDIS_ENABLED"); v != "" {
		cfg.Redis.Enabled = strings.ToLower(v) == "true" || v == "1"
	}
	if v := os.Getenv("APP_REDIS_HOST"); v != "" {
		cfg.Redis.Host = v
	}
	if v := os.Getenv("APP_REDIS_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Redis.Port = n
		}
	}
	if v := os.Getenv("APP_REDIS_TIMEOUT"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.Redis.Timeout = f
		}
	}
	if v := os.Getenv("APP_REDIS_DATABASE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Redis.Database = n
		}
	}
	if v := os.Getenv("APP_REDIS_USERNAME"); v != "" {
		cfg.Redis.Username = v
	}
	if v := os.Getenv("APP_REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}
	if v := os.Getenv("APP_REDIS_PREFIX"); v != "" {
		cfg.Redis.Prefix = v
	}
	if v := os.Getenv("APP_REDIS_AUTH_CACHE_TTL"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Redis.AuthCacheTTL = n
		}
	}
	if v := os.Getenv("APP_REDIS_KEY_SECRET"); v != "" {
		cfg.Redis.KeySecret = v
	}

	if v := os.Getenv("APP_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = v
	}
}

func applyDefaults(cfg *Config) {
	if cfg.Server.Addr == "" {
		cfg.Server.Addr = ":8080"
	}
	if cfg.DB.Host == "" {
		cfg.DB.Host = "127.0.0.1"
	}
	if cfg.DB.Port == 0 {
		cfg.DB.Port = 3306
	}
	if cfg.DB.Charset == "" {
		cfg.DB.Charset = "utf8mb4"
	}
	if cfg.DB.MaxOpenConns == 0 {
		cfg.DB.MaxOpenConns = 25
	}
	if cfg.DB.MaxIdleConns == 0 {
		cfg.DB.MaxIdleConns = 10
	}
	if cfg.DB.ConnMaxLifetimeSec == 0 {
		cfg.DB.ConnMaxLifetimeSec = 300
	}
	if cfg.DB.ConnMaxIdleTimeSec == 0 {
		cfg.DB.ConnMaxIdleTimeSec = 60
	}
	if cfg.Admin.SessionName == "" {
		cfg.Admin.SessionName = "mediamtx_admin"
	}
	if cfg.Admin.CookieLifetime == 0 {
		cfg.Admin.CookieLifetime = 7200
	}
	if cfg.Admin.OTPIssuer == "" {
		cfg.Admin.OTPIssuer = "MediaMTX Admin"
	}
	if cfg.Security.MaxPayloadBytes == 0 {
		cfg.Security.MaxPayloadBytes = 102400
	}
	if cfg.Security.ContentSecurityPolicy == "" {
		cfg.Security.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
	}
	if cfg.Redis.Host == "" {
		cfg.Redis.Host = "127.0.0.1"
	}
	if cfg.Redis.Port == 0 {
		cfg.Redis.Port = 6379
	}
	if cfg.Redis.Timeout == 0 {
		cfg.Redis.Timeout = 0.2
	}
	if cfg.Redis.Prefix == "" {
		cfg.Redis.Prefix = "mediamtx_auth:"
	}
	if cfg.Redis.AuthCacheTTL == 0 {
		cfg.Redis.AuthCacheTTL = 10
	}
	if cfg.Logging.Level == "" {
		cfg.Logging.Level = "error"
	}
}
