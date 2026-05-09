package cache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/config"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"github.com/redis/go-redis/v9"
)

// CachedUser はキャッシュに保存するユーザー情報です。
type CachedUser struct {
	ID       int64  `json:"u"`
	Username string `json:"n"`
}

// RedisAuthCache はRedisを使った認証結果キャッシュです。
// PHPのRedisAuthCache実装と互換性があります。
type RedisAuthCache struct {
	client    *redis.Client
	logger    *support.Logger
	prefix    string
	keySecret string
	ttl       time.Duration
	version   string
	mu        sync.Mutex
	disabled  bool
}

// DiagnosticResult はRedis診断の結果です。
type DiagnosticResult struct {
	Enabled            bool   `json:"enabled"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Database           int    `json:"database"`
	Prefix             string `json:"prefix"`
	AuthCacheTTL       int    `json:"auth_cache_ttl"`
	PasswordConfigured bool   `json:"password_configured"`
	UsernameConfigured bool   `json:"username_configured"`
	Connected          bool   `json:"connected"`
	Authenticated      bool   `json:"authenticated"`
	DatabaseSelected   bool   `json:"database_selected"`
	PingOK             bool   `json:"ping_ok"`
	WriteOK            bool   `json:"write_ok"`
	DeleteOK           bool   `json:"delete_ok"`
	Message            string `json:"message"`
	Error              string `json:"error,omitempty"`
}

// NewRedisAuthCache はConfigからRedisキャッシュを作成します。
// Redisが無効・接続不可の場合はno-opキャッシュを返します。
func NewRedisAuthCache(cfg *config.Config, logger *support.Logger) *RedisAuthCache {
	redisCfg := &cfg.Redis
	ttl := redisCfg.AuthCacheTTL
	if ttl < 0 {
		ttl = 0
	}
	if ttl > 300 {
		ttl = 300
	}
	keySecret := resolveKeySecret(cfg)
	prefix := redisCfg.Prefix

	if !redisCfg.Enabled || ttl == 0 {
		return &RedisAuthCache{
			logger:    logger,
			prefix:    prefix,
			keySecret: keySecret,
			disabled:  true,
		}
	}

	opts := &redis.Options{
		Addr:        fmt.Sprintf("%s:%d", redisCfg.Host, redisCfg.Port),
		DB:          redisCfg.Database,
		DialTimeout: time.Duration(redisCfg.Timeout * float64(time.Second)),
		ReadTimeout: time.Duration(redisCfg.Timeout * float64(time.Second)),
	}
	if redisCfg.Password != "" {
		opts.Password = redisCfg.Password
		opts.Username = redisCfg.Username
	}

	client := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		logger.Warn("Redis キャッシュに接続できません。DB認証へフォールバックします。", "error", err.Error())
		client.Close()
		return &RedisAuthCache{
			logger:    logger,
			prefix:    prefix,
			keySecret: keySecret,
			disabled:  true,
		}
	}

	return &RedisAuthCache{
		client:    client,
		logger:    logger,
		prefix:    prefix,
		keySecret: keySecret,
		ttl:       time.Duration(ttl) * time.Second,
	}
}

// GetSuccess はキャッシュから認証成功ユーザーを取得します。
func (c *RedisAuthCache) GetSuccess(username, password, ip, action, path string) *CachedUser {
	if c.isDisabled() {
		return nil
	}

	ctx := context.Background()
	key := c.buildAuthKey(ctx, username, password, ip, action, path)

	val, err := c.client.Get(ctx, key).Result()
	if err != nil {
		if err != redis.Nil {
			c.logger.Warn("Redis GET 失敗", "error", err.Error())
			c.disable()
		}
		return nil
	}

	var user CachedUser
	if err := json.Unmarshal([]byte(val), &user); err != nil {
		return nil
	}
	if user.Username == "" {
		return nil
	}
	return &user
}

// PutSuccess は認証成功結果をキャッシュに保存します。
func (c *RedisAuthCache) PutSuccess(username, password, ip, action, path string, user CachedUser) {
	if c.isDisabled() {
		return
	}

	ctx := context.Background()
	key := c.buildAuthKey(ctx, username, password, ip, action, path)

	data, err := json.Marshal(user)
	if err != nil {
		return
	}

	if err := c.client.Set(ctx, key, data, c.ttl).Err(); err != nil {
		c.logger.Warn("Redis SET 失敗", "error", err.Error())
		c.disable()
	}
}

// Invalidate はバージョンをインクリメントしてキャッシュを無効化します。
func (c *RedisAuthCache) Invalidate() {
	if c.isDisabled() {
		return
	}

	ctx := context.Background()
	if err := c.client.Incr(ctx, c.prefix+"version").Err(); err != nil {
		c.logger.Warn("Redis INCR(version) 失敗", "error", err.Error())
		c.disable()
		return
	}

	c.mu.Lock()
	c.version = ""
	c.mu.Unlock()
}

// Diagnose はRedis接続を診断します。
func Diagnose(cfg *config.Config) DiagnosticResult {
	redisCfg := &cfg.Redis
	res := DiagnosticResult{
		Enabled:            redisCfg.Enabled,
		Host:               redisCfg.Host,
		Port:               redisCfg.Port,
		Database:           redisCfg.Database,
		Prefix:             redisCfg.Prefix,
		AuthCacheTTL:       redisCfg.AuthCacheTTL,
		PasswordConfigured: redisCfg.Password != "",
		UsernameConfigured: redisCfg.Username != "",
	}

	if !redisCfg.Enabled {
		res.Message = "Redis キャッシュは無効です。"
		return res
	}

	opts := &redis.Options{
		Addr:        fmt.Sprintf("%s:%d", redisCfg.Host, redisCfg.Port),
		DB:          redisCfg.Database,
		DialTimeout: time.Duration(redisCfg.Timeout * float64(time.Second)),
		ReadTimeout: time.Duration(redisCfg.Timeout * float64(time.Second)),
	}
	if redisCfg.Password != "" {
		opts.Password = redisCfg.Password
		opts.Username = redisCfg.Username
	}

	client := redis.NewClient(opts)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		res.Error = err.Error()
		res.Message = "Redis 接続確認に失敗しました。"
		return res
	}
	res.Connected = true
	res.Authenticated = true
	res.DatabaseSelected = true
	res.PingOK = true

	// 一時キーの書き込み・読み込み・削除テスト
	testKey := redisCfg.Prefix + "diagnostic:test"
	testVal := "ping_test"
	if err := client.Set(ctx, testKey, testVal, 5*time.Second).Err(); err != nil {
		res.Error = err.Error()
		res.Message = "Redis 書き込みテストに失敗しました。"
		return res
	}
	got, err := client.Get(ctx, testKey).Result()
	res.WriteOK = err == nil && got == testVal

	delCount, err := client.Del(ctx, testKey).Result()
	res.DeleteOK = err == nil && delCount == 1

	if res.PingOK && res.WriteOK {
		res.Message = "Redis へ正常に接続し、一時キーの読み書きに成功しました。"
	} else {
		res.Message = "Redis へ接続しましたが、一部の確認に失敗しました。"
	}

	return res
}

func (c *RedisAuthCache) isDisabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client == nil || c.disabled
}

func (c *RedisAuthCache) disable() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.disabled = true
}

func (c *RedisAuthCache) buildAuthKey(ctx context.Context, username, password, ip, action, path string) string {
	ver := c.getVersion(ctx)
	plain := strings.Join([]string{username, password, ip, action, path}, "\n")
	mac := hmac.New(sha256.New, []byte(c.keySecret))
	mac.Write([]byte(plain))
	digest := fmt.Sprintf("%x", mac.Sum(nil))
	return c.prefix + "auth:" + ver + ":" + digest
}

func (c *RedisAuthCache) getVersion(ctx context.Context) string {
	c.mu.Lock()
	if c.version != "" {
		v := c.version
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()

	ver, err := c.client.Get(ctx, c.prefix+"version").Result()
	if err != nil {
		ver = "0"
	}

	c.mu.Lock()
	c.version = ver
	c.mu.Unlock()
	return ver
}

func resolveKeySecret(cfg *config.Config) string {
	if cfg.Redis.KeySecret != "" {
		return cfg.Redis.KeySecret
	}
	// フォールバック: DB設定からハッシュ生成
	plain := strings.Join([]string{
		cfg.Redis.Prefix,
		cfg.DB.Host,
		cfg.DB.Name,
		cfg.DB.User,
		cfg.DB.Pass,
	}, "|")
	h := sha256.Sum256([]byte(plain))
	return fmt.Sprintf("%x", h)
}
