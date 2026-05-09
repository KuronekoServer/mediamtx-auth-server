package auth

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/cache"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"golang.org/x/crypto/bcrypt"
)

// AuthResult は認証結果を表します。
type AuthResult struct {
	OK      bool
	Status  int
	Message string
}

// AuthRequest はmediamtxから送られる認証リクエストを表します。
type AuthRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	Action   string `json:"action"`
	Path     string `json:"path"`
}

// Service はmediamtx認証ロジックを実装します。
type Service struct {
	users            *repository.UserRepository
	ips              *repository.AllowedIPRepository
	permissions      *repository.PermissionRepository
	publishDeniedIPs *repository.PublishDeniedIPRepository
	authLogs         *repository.AuthLogRepository
	logger           *support.Logger
	authCache        *cache.RedisAuthCache
}

// NewService はServiceを作成します。
func NewService(
	users *repository.UserRepository,
	ips *repository.AllowedIPRepository,
	permissions *repository.PermissionRepository,
	publishDeniedIPs *repository.PublishDeniedIPRepository,
	authLogs *repository.AuthLogRepository,
	logger *support.Logger,
	authCache *cache.RedisAuthCache,
) *Service {
	return &Service{
		users:            users,
		ips:              ips,
		permissions:      permissions,
		publishDeniedIPs: publishDeniedIPs,
		authLogs:         authLogs,
		logger:           logger,
		authCache:        authCache,
	}
}

// Authenticate はmediamtxリクエストを認証します。
func (s *Service) Authenticate(req AuthRequest, gatewayIP string) AuthResult {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		s.record(repository.AuthLogInput{
			RequestedUsername: req.User,
			Action:            action,
			Path:              s.normalizePath(req.Path),
			IPAddress:         req.IP,
			GatewayIP:         strPtr(gatewayIP),
			StatusCode:        400,
			Success:           false,
			Reason:            "missing_action",
		})
		s.logger.Warn("MediaMTX 認証: action が空です")
		return AuthResult{false, 400, "missing action"}
	}

	username := strings.TrimSpace(req.User)
	password := req.Password
	ip := strings.TrimSpace(req.IP)
	path := s.normalizePath(req.Path)

	// Redis キャッシュ確認
	if s.authCache != nil {
		if cached := s.authCache.GetSuccess(username, password, ip, action, path); cached != nil {
			s.record(repository.AuthLogInput{
				RequestedUsername: username,
				ResolvedUsername:  strPtr(cached.Username),
				UserID:            int64Ptr(cached.ID),
				Action:            action,
				Path:              path,
				IPAddress:         ip,
				GatewayIP:         strPtr(gatewayIP),
				StatusCode:        200,
				Success:           true,
				Reason:            "success",
			})
			s.logger.Debug("MediaMTX 認証: Redis キャッシュヒット", "username", cached.Username, "action", action, "path", path)
			return AuthResult{true, 200, "ok"}
		}
	}

	// ユーザー検索
	user, err := s.users.FindByUsername(username)
	if err != nil {
		s.logger.Error("ユーザー検索エラー", "error", err.Error())
	}
	if user != nil && !user.IsActive {
		user = nil
	}

	// 匿名ユーザーへのフォールバック
	if user == nil && (username == "" || strings.EqualFold(username, "any")) {
		user, err = s.users.FindFirstAnonymousActive()
		if err != nil {
			s.logger.Error("匿名ユーザー検索エラー", "error", err.Error())
		}
	}

	if user == nil {
		s.logger.Warn("MediaMTX 認証: ユーザーが見つかりません", "username", username)
		s.record(repository.AuthLogInput{
			RequestedUsername: username,
			Action:            action,
			Path:              path,
			IPAddress:         ip,
			GatewayIP:         strPtr(gatewayIP),
			StatusCode:        401,
			Success:           false,
			Reason:            "user_not_found",
		})
		return AuthResult{false, 401, "unauthorized"}
	}

	// パスワード検証
	if !s.verifyPassword(user, username, password) {
		s.record(repository.AuthLogInput{
			RequestedUsername: username,
			ResolvedUsername:  strPtr(user.Username),
			UserID:            int64Ptr(user.ID),
			Action:            action,
			Path:              path,
			IPAddress:         ip,
			GatewayIP:         strPtr(gatewayIP),
			StatusCode:        401,
			Success:           false,
			Reason:            "invalid_password",
		})
		return AuthResult{false, 401, "unauthorized"}
	}

	// IP許可チェック
	ipAllowed, err := s.ips.AllowsForUser(user.ID, ip)
	if err != nil {
		s.logger.Error("IP確認エラー", "error", err.Error())
	}
	if !ipAllowed {
		s.logger.Warn("MediaMTX 認証: IP 拒否", "username", user.Username, "ip", ip)
		s.record(repository.AuthLogInput{
			RequestedUsername: username,
			ResolvedUsername:  strPtr(user.Username),
			UserID:            int64Ptr(user.ID),
			Action:            action,
			Path:              path,
			IPAddress:         ip,
			GatewayIP:         strPtr(gatewayIP),
			StatusCode:        403,
			Success:           false,
			Reason:            "ip_not_allowed",
		})
		return AuthResult{false, 403, "ip not allowed"}
	}

	// publish拒否IPチェック
	if action == "publish" {
		denied, err := s.publishDeniedIPs.IsDeniedForUser(user.ID, ip)
		if err != nil {
			s.logger.Error("publish拒否IP確認エラー", "error", err.Error())
		}
		if denied {
			s.logger.Warn("MediaMTX 認証: publish 拒否 IP", "username", user.Username, "ip", ip)
			s.record(repository.AuthLogInput{
				RequestedUsername: username,
				ResolvedUsername:  strPtr(user.Username),
				UserID:            int64Ptr(user.ID),
				Action:            action,
				Path:              path,
				IPAddress:         ip,
				GatewayIP:         strPtr(gatewayIP),
				StatusCode:        403,
				Success:           false,
				Reason:            "publish_ip_denied",
			})
			return AuthResult{false, 403, "publish denied from this ip"}
		}
	}

	// 専用ストリームキー保護チェック（匿名ユーザーの場合）
	if user.AllowAnonymous {
		ok, err := s.isPathAvailableForAnonymous(action, path)
		if err != nil {
			s.logger.Error("パスチェックエラー", "error", err.Error())
		}
		if !ok {
			s.logger.Warn("MediaMTX 認証: 専用ストリームキーへのアクセス拒否", "username", user.Username, "action", action, "path", path)
			s.record(repository.AuthLogInput{
				RequestedUsername: username,
				ResolvedUsername:  strPtr(user.Username),
				UserID:            int64Ptr(user.ID),
				Action:            action,
				Path:              path,
				IPAddress:         ip,
				GatewayIP:         strPtr(gatewayIP),
				StatusCode:        403,
				Success:           false,
				Reason:            "exclusive_path_denied",
			})
			return AuthResult{false, 403, "permission denied"}
		}
	}

	// パーミッションチェック
	permOK, err := s.isPermissionAllowed(user.ID, action, path)
	if err != nil {
		s.logger.Error("パーミッションチェックエラー", "error", err.Error())
	}
	if !permOK {
		s.logger.Warn("MediaMTX 認証: 権限拒否", "username", user.Username, "action", action, "path", path)
		s.record(repository.AuthLogInput{
			RequestedUsername: username,
			ResolvedUsername:  strPtr(user.Username),
			UserID:            int64Ptr(user.ID),
			Action:            action,
			Path:              path,
			IPAddress:         ip,
			GatewayIP:         strPtr(gatewayIP),
			StatusCode:        403,
			Success:           false,
			Reason:            "permission_denied",
		})
		return AuthResult{false, 403, "permission denied"}
	}

	// 認証成功
	s.record(repository.AuthLogInput{
		RequestedUsername: username,
		ResolvedUsername:  strPtr(user.Username),
		UserID:            int64Ptr(user.ID),
		Action:            action,
		Path:              path,
		IPAddress:         ip,
		GatewayIP:         strPtr(gatewayIP),
		StatusCode:        200,
		Success:           true,
		Reason:            "success",
	})

	if s.authCache != nil {
		s.authCache.PutSuccess(username, password, ip, action, path, cache.CachedUser{
			ID:       user.ID,
			Username: user.Username,
		})
	}

	s.logger.Info("MediaMTX 認証: 成功", "username", user.Username, "action", action, "path", path, "ip", ip)
	return AuthResult{true, 200, "ok"}
}

func (s *Service) verifyPassword(user *repository.User, requestedUsername, password string) bool {
	if user.AllowAnonymous && (requestedUsername == "" || strings.EqualFold(requestedUsername, "any")) {
		return true
	}

	if user.PasswordHash == "" {
		return password == ""
	}

	err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		s.logger.Warn("MediaMTX 認証: パスワード不一致", "username", user.Username)
		return false
	}
	return true
}

func (s *Service) isPathAvailableForAnonymous(action, path string) (bool, error) {
	// 非匿名ユーザーの完全一致pathが存在するか
	exact, err := s.permissions.HasNonAnonymousExactPath(action, path)
	if err != nil {
		return true, err
	}
	if exact {
		return false, nil
	}

	// 非匿名ユーザーの正規表現pathにマッチするか
	regexPaths, err := s.permissions.NonAnonymousRegexPathsByAction(action)
	if err != nil {
		return true, err
	}
	for _, pattern := range regexPaths {
		re, err := compileRegex(pattern)
		if err != nil || re == nil {
			s.logger.Warn("MediaMTX 認証: 正規表現が無効です", "pattern", pattern)
			continue
		}
		if re.MatchString(path) {
			return false, nil
		}
	}
	return true, nil
}

func (s *Service) isPermissionAllowed(userID int64, action, path string) (bool, error) {
	// 直接マッチ（完全一致 or 空path）
	direct, err := s.permissions.HasDirectPermission(userID, action, path)
	if err != nil {
		return false, err
	}
	if direct {
		return true, nil
	}

	// 正規表現マッチ
	regexPaths, err := s.permissions.RegexPermissionsByUserAction(userID, action)
	if err != nil {
		return false, err
	}
	for _, pattern := range regexPaths {
		re, err := compileRegex(pattern)
		if err != nil || re == nil {
			s.logger.Warn("MediaMTX 認証: 正規表現が無効です", "pattern", pattern)
			continue
		}
		if re.MatchString(path) {
			return true, nil
		}
	}
	return false, nil
}

func compileRegex(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("正規表現コンパイル失敗 %q: %w", pattern, err)
	}
	return re, nil
}

func (s *Service) normalizePath(path string) string {
	path = strings.TrimSpace(path)
	runes := []rune(path)
	if len(runes) > 255 {
		return string(runes[:255])
	}
	_ = utf8.ValidString(path)
	return path
}

func (s *Service) record(input repository.AuthLogInput) {
	s.authLogs.Record(input)
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func int64Ptr(n int64) *int64 {
	return &n
}
