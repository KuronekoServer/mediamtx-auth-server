package admin

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/security"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"golang.org/x/crypto/bcrypt"
)

var adminUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{3,128}$`)

// AdminUserService は管理者ユーザー管理ロジックです。
type AdminUserService struct {
	admins *repository.AdminUserRepository
	totp   *security.Totp
	logger *support.Logger
}

// NewAdminUserService はAdminUserServiceを作成します。
func NewAdminUserService(admins *repository.AdminUserRepository, logger *support.Logger) *AdminUserService {
	return &AdminUserService{
		admins: admins,
		totp:   &security.Totp{},
		logger: logger,
	}
}

// AdminActionResult は管理者操作の結果です。
type AdminActionResult struct {
	OK       bool
	Messages []string
}

// ListAdmins は全管理者を返します。
func (s *AdminUserService) ListAdmins() ([]repository.AdminUser, error) {
	return s.admins.All()
}

// CreateAdmin は新しい管理者を作成します。
func (s *AdminUserService) CreateAdmin(form map[string]string) AdminActionResult {
	username := strings.TrimSpace(form["username"])
	password := form["password"]
	confirm := form["password_confirm"]

	var messages []string
	if username == "" || !adminUsernamePattern.MatchString(username) {
		messages = append(messages, "ユーザー名は英数字と記号 (._:@-) を使用し3文字以上128文字以下で入力してください。")
	}
	if password == "" || confirm == "" {
		messages = append(messages, "パスワードと確認用パスワードを入力してください。")
	} else if password != confirm {
		messages = append(messages, "パスワードが一致しません。")
	} else if len(password) < 12 {
		messages = append(messages, "パスワードは12文字以上にしてください。")
	}

	if len(messages) > 0 {
		return AdminActionResult{false, messages}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return AdminActionResult{false, []string{"パスワードのハッシュ化に失敗しました。"}}
	}

	id, err := s.admins.Create(username, string(hash))
	if err != nil {
		s.logger.Error("管理者作成失敗", "error", err.Error())
		return AdminActionResult{false, []string{"管理者作成に失敗しました。既に同じユーザー名が存在していないか確認してください。"}}
	}

	s.logger.Info("管理者を作成しました", "id", id, "username", username)
	return AdminActionResult{true, []string{"管理者ユーザーを作成しました。"}}
}

// ResetPassword は管理者のパスワードをリセットします。
func (s *AdminUserService) ResetPassword(adminID int64, form map[string]string) AdminActionResult {
	admin, err := s.admins.FindByID(adminID)
	if err != nil || admin == nil {
		return AdminActionResult{false, []string{"対象の管理者が見つかりません。"}}
	}

	newPassword := form["new_password"]
	confirm := form["new_password_confirm"]

	var messages []string
	if newPassword == "" || confirm == "" {
		messages = append(messages, "新しいパスワードと確認を入力してください。")
	} else if newPassword != confirm {
		messages = append(messages, "パスワードが一致しません。")
	} else if len(newPassword) < 12 {
		messages = append(messages, "パスワードは12文字以上にしてください。")
	}

	if len(messages) > 0 {
		return AdminActionResult{false, messages}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return AdminActionResult{false, []string{"パスワードのハッシュ化に失敗しました。"}}
	}

	if err := s.admins.UpdatePassword(adminID, string(hash)); err != nil {
		s.logger.Error("パスワード更新失敗", "error", err.Error())
		return AdminActionResult{false, []string{"パスワードの更新に失敗しました。"}}
	}

	s.logger.Info("管理者パスワードを更新しました", "id", adminID, "username", admin.Username)
	return AdminActionResult{true, []string{"パスワードを更新しました。"}}
}

// GenerateOTPSecret はOTPシークレットを生成します。
func (s *AdminUserService) GenerateOTPSecret() (string, error) {
	return s.totp.GenerateSecret()
}

// BuildOtpAuthURI はotpauth://URIを構築します。
func (s *AdminUserService) BuildOtpAuthURI(label, issuer, secret string) string {
	return s.totp.BuildOtpAuthURI(label, issuer, secret)
}

// VerifyAndEnableOTP はOTPコードを検証してOTPを有効化します。
func (s *AdminUserService) VerifyAndEnableOTP(adminID int64, secret, code string) AdminActionResult {
	admin, err := s.admins.FindByID(adminID)
	if err != nil || admin == nil {
		return AdminActionResult{false, []string{"対象の管理者が見つかりません。"}}
	}

	ok, err := s.totp.VerifyCode(secret, code)
	if err != nil {
		s.logger.Error("OTP検証失敗", "error", err.Error())
		return AdminActionResult{false, []string{"OTP 検証に失敗しました。"}}
	}
	if !ok {
		return AdminActionResult{false, []string{"ワンタイムパスコードが正しくありません。"}}
	}

	if err := s.admins.SetOTP(adminID, &secret, true); err != nil {
		s.logger.Error("OTP有効化失敗", "error", err.Error())
		return AdminActionResult{false, []string{"OTP の有効化に失敗しました。"}}
	}

	s.logger.Info("管理者のOTPを有効化しました", "id", adminID, "username", admin.Username)
	return AdminActionResult{true, []string{"ワンタイムパスワードを有効化しました。"}}
}

// DisableOTP はOTPを無効化します。
func (s *AdminUserService) DisableOTP(adminID int64) AdminActionResult {
	admin, err := s.admins.FindByID(adminID)
	if err != nil || admin == nil {
		return AdminActionResult{false, []string{"対象の管理者が見つかりません。"}}
	}

	if err := s.admins.SetOTP(adminID, nil, false); err != nil {
		s.logger.Error("OTP無効化失敗", "error", err.Error())
		return AdminActionResult{false, []string{"OTP の無効化に失敗しました。"}}
	}

	s.logger.Info("管理者のOTPを無効化しました", "id", adminID, "username", admin.Username)
	return AdminActionResult{true, []string{"ワンタイムパスワードを無効化しました。"}}
}

// AuthService は管理者認証ロジックです。
type AuthService struct {
	admins *repository.AdminUserRepository
	totp   *security.Totp
	logger *support.Logger
}

// NewAuthService はAuthServiceを作成します。
func NewAuthService(admins *repository.AdminUserRepository, logger *support.Logger) *AuthService {
	return &AuthService{
		admins: admins,
		totp:   &security.Totp{},
		logger: logger,
	}
}

// AuthServiceResult はログイン結果です。
type AuthServiceResult struct {
	OK       bool
	Admin    *repository.AdminUser
	Messages []string
}

// AttemptLogin はユーザー名・パスワード・OTPコードで認証を試みます。
func (s *AuthService) AttemptLogin(username, password, otpCode string) AuthServiceResult {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return AuthServiceResult{false, nil, []string{"ユーザー名とパスワードを入力してください。"}}
	}

	admin, err := s.admins.FindByUsername(username)
	if err != nil {
		s.logger.Error("管理者検索エラー", "error", err.Error())
		return AuthServiceResult{false, nil, []string{"ログインに失敗しました。"}}
	}
	if admin == nil {
		s.logger.Warn("管理者認証失敗: ユーザーが存在しません", "username", username)
		return AuthServiceResult{false, nil, []string{"ユーザー名またはパスワードが正しくありません。"}}
	}

	if err := bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(password)); err != nil {
		s.logger.Warn("管理者認証失敗: パスワード不一致", "username", username)
		return AuthServiceResult{false, nil, []string{"ユーザー名またはパスワードが正しくありません。"}}
	}

	// パスワードの再ハッシュが必要か（コスト変更時）
	if cost, err := bcrypt.Cost([]byte(admin.PasswordHash)); err == nil && cost != bcrypt.DefaultCost {
		if newHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost); err == nil {
			s.admins.UpdatePassword(admin.ID, string(newHash)) //nolint:errcheck
		}
	}

	// TOTP検証
	if admin.OTPEnabled {
		if admin.OTPSecret == nil || *admin.OTPSecret == "" {
			s.logger.Error("管理者OTP設定が不正です。", "username", username)
			return AuthServiceResult{false, nil, []string{"OTP設定が不正です。管理者に連絡してください。"}}
		}
		if otpCode == "" {
			return AuthServiceResult{false, nil, []string{"ワンタイムパスワードを入力してください。"}}
		}
		ok, err := s.totp.VerifyCode(*admin.OTPSecret, otpCode)
		if err != nil {
			s.logger.Error("OTP検証エラー", "error", err.Error())
			return AuthServiceResult{false, nil, []string{"OTP 検証に失敗しました。"}}
		}
		if !ok {
			s.logger.Warn("管理者認証失敗: OTP不正", "username", username)
			return AuthServiceResult{false, nil, []string{"ワンタイムパスワードが正しくありません。"}}
		}
	}

	s.logger.Info("管理者ログイン成功", "username", username)
	return AuthServiceResult{true, admin, nil}
}

// OTPIssuer はOTP発行者名を使うビルダー（管理者ラベル作成）
func OTPLabel(issuer, username string) string {
	return fmt.Sprintf("%s:%s", issuer, username)
}
