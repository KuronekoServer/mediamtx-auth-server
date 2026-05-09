package admin

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/cache"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"golang.org/x/crypto/bcrypt"
)

var allowedActions = []string{"publish", "read", "playback", "api", "metrics", "pprof"}

// DashboardService はMediaMTXユーザー管理ロジックです。
type DashboardService struct {
	users            *repository.UserRepository
	ips              *repository.AllowedIPRepository
	permissions      *repository.PermissionRepository
	publishDeniedIPs *repository.PublishDeniedIPRepository
	logger           *support.Logger
	authCache        *cache.RedisAuthCache
}

// NewDashboardService はDashboardServiceを作成します。
func NewDashboardService(
	users *repository.UserRepository,
	ips *repository.AllowedIPRepository,
	permissions *repository.PermissionRepository,
	publishDeniedIPs *repository.PublishDeniedIPRepository,
	logger *support.Logger,
	authCache *cache.RedisAuthCache,
) *DashboardService {
	return &DashboardService{
		users:            users,
		ips:              ips,
		permissions:      permissions,
		publishDeniedIPs: publishDeniedIPs,
		logger:           logger,
		authCache:        authCache,
	}
}

// UserFormResult はユーザーフォーム操作の結果です。
type UserFormResult struct {
	OK       bool
	Messages []string
	UserID   *int64
}

// CreateUser は新しいMediaMTXユーザーを作成します。
func (s *DashboardService) CreateUser(form map[string]string) UserFormResult {
	v, err := s.validateUserForm(form, true)
	if err != nil {
		return UserFormResult{false, []string{err.Error()}, nil}
	}
	if len(v.messages) > 0 {
		return UserFormResult{false, v.messages, nil}
	}

	id, err := s.users.Create(v.username, v.passwordHash, v.allowAnonymous, v.isActive)
	if err != nil {
		s.logger.Error("ユーザー作成失敗", "error", err.Error())
		return UserFormResult{false, []string{"ユーザーの作成に失敗しました。"}, nil}
	}

	if err := s.ips.Replace(id, v.ips); err != nil {
		s.logger.Error("許可IP保存失敗", "error", err.Error())
	}
	if err := s.permissions.Replace(id, v.permissions); err != nil {
		s.logger.Error("パーミッション保存失敗", "error", err.Error())
	}
	if err := s.publishDeniedIPs.Replace(id, v.publishDeniedIPs); err != nil {
		s.logger.Error("publish拒否IP保存失敗", "error", err.Error())
	}

	if s.authCache != nil {
		s.authCache.Invalidate()
	}

	s.logger.Info("MediaMTX ユーザーを作成しました", "username", v.username)
	return UserFormResult{true, []string{"ユーザーを作成しました。"}, &id}
}

// UpdateUser はMediaMTXユーザーを更新します。
func (s *DashboardService) UpdateUser(userID int64, form map[string]string) UserFormResult {
	v, err := s.validateUserForm(form, false)
	if err != nil {
		return UserFormResult{false, []string{err.Error()}, &userID}
	}
	if len(v.messages) > 0 {
		return UserFormResult{false, v.messages, &userID}
	}

	var ph *string
	if v.passwordHash != "" {
		ph = &v.passwordHash
	}

	if err := s.users.Update(userID, v.username, ph, v.allowAnonymous, v.isActive); err != nil {
		s.logger.Error("ユーザー更新失敗", "error", err.Error())
		return UserFormResult{false, []string{"ユーザーの更新に失敗しました。"}, &userID}
	}

	s.ips.Replace(userID, v.ips)                           //nolint:errcheck
	s.permissions.Replace(userID, v.permissions)           //nolint:errcheck
	s.publishDeniedIPs.Replace(userID, v.publishDeniedIPs) //nolint:errcheck

	if s.authCache != nil {
		s.authCache.Invalidate()
	}

	s.logger.Info("MediaMTX ユーザーを更新しました", "username", v.username, "id", userID)
	return UserFormResult{true, []string{"ユーザーを更新しました。"}, &userID}
}

// DeleteUser はMediaMTXユーザーを削除します。
func (s *DashboardService) DeleteUser(userID int64, username string) {
	if err := s.users.Delete(userID); err != nil {
		s.logger.Error("ユーザー削除失敗", "error", err.Error())
	}
	if s.authCache != nil {
		s.authCache.Invalidate()
	}
	s.logger.Info("MediaMTX ユーザーを削除しました", "username", username, "id", userID)
}

// userFormValidated はフォームバリデーションの結果です。
type userFormValidated struct {
	username         string
	passwordHash     string
	allowAnonymous   bool
	isActive         bool
	ips              []string
	publishDeniedIPs []string
	permissions      []repository.Permission
	messages         []string
}

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)

func (s *DashboardService) validateUserForm(form map[string]string, isCreate bool) (*userFormValidated, error) {
	var messages []string
	result := &userFormValidated{}

	username := strings.TrimSpace(form["username"])
	if username == "" {
		messages = append(messages, "ユーザー名を入力してください。")
	} else if !usernamePattern.MatchString(username) {
		messages = append(messages, "ユーザー名は英数字と記号 (._:@-) のみ使用できます (最大128文字)。")
	}
	result.username = username

	result.allowAnonymous = form["allow_anonymous"] == "1"
	result.isActive = form["is_active"] == "1"

	password := form["password"]
	passwordConfirm := form["password_confirm"]
	if passwordConfirm == "" {
		passwordConfirm = password
	}

	if isCreate || password != "" {
		if password != passwordConfirm {
			messages = append(messages, "パスワードが一致しません。")
		} else if !result.allowAnonymous && len(password) < 8 {
			messages = append(messages, "パスワードは8文字以上にしてください。")
		} else if result.allowAnonymous && password == "" {
			result.passwordHash = ""
		} else {
			hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				return nil, fmt.Errorf("パスワードのハッシュ化に失敗しました: %w", err)
			}
			result.passwordHash = string(hash)
		}
	}

	if isCreate && !result.allowAnonymous && result.passwordHash == "" {
		messages = append(messages, "パスワードを設定してください。")
	}

	// 許可IP
	ips, ipMessages := parseIPs(form["allowed_ips"])
	messages = append(messages, ipMessages...)
	result.ips = ips

	// publish拒否IP
	deniedIPs, denyMessages := parseIPs(form["publish_denied_ips"])
	messages = append(messages, denyMessages...)
	result.publishDeniedIPs = deniedIPs

	// パーミッション
	perms, permMessages := parsePermissions(form["permissions_raw"])
	messages = append(messages, permMessages...)
	result.permissions = perms

	result.messages = messages
	return result, nil
}

func parseIPs(raw string) ([]string, []string) {
	var ips []string
	var messages []string
	seen := map[string]bool{}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		parsed := net.ParseIP(line)
		if parsed == nil {
			messages = append(messages, fmt.Sprintf("IPアドレス %q が無効です。", line))
			continue
		}
		normalized := parsed.String()
		if !seen[normalized] {
			seen[normalized] = true
			ips = append(ips, normalized)
		}
	}
	return ips, messages
}

func parsePermissions(raw string) ([]repository.Permission, []string) {
	var perms []repository.Permission
	var messages []string
	lines := strings.Split(strings.TrimSpace(raw), "\n")

	if len(lines) == 0 || (len(lines) == 1 && strings.TrimSpace(lines[0]) == "") {
		return nil, []string{"少なくとも1件の権限を設定してください。"}
	}

	for i, line := range lines {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		action := strings.TrimSpace(parts[0])
		pathRaw := ""
		if len(parts) == 2 {
			pathRaw = strings.TrimSpace(parts[1])
		}

		if action == "" || !contains(allowedActions, action) {
			messages = append(messages, fmt.Sprintf("%d行目: action が無効です。", i+1))
			continue
		}

		isRegex := false
		path := truncateRunes(pathRaw, 255)
		if path != "" && path[0] == '~' {
			isRegex = true
			path = path[1:]
			if path == "" {
				messages = append(messages, fmt.Sprintf("%d行目: 正規表現が空です。", i+1))
				continue
			}
		}

		perms = append(perms, repository.Permission{
			Action:  action,
			Path:    truncateRunes(path, 255),
			IsRegex: isRegex,
		})
	}

	if len(perms) == 0 {
		messages = append(messages, "少なくとも1件の権限を設定してください。")
	}

	return perms, messages
}

func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

func truncateRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) > max {
		return string(runes[:max])
	}
	_ = utf8.ValidString(s)
	return s
}
