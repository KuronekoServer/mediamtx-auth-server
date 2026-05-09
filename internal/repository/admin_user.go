package repository

import (
	"database/sql"
	"fmt"
	"time"
)

// AdminUser はadmin_usersテーブルの行を表します。
type AdminUser struct {
	ID           int64
	Username     string
	PasswordHash string
	IsActive     bool
	OTPSecret    *string
	OTPEnabled   bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// AdminUserRepository はadmin_usersの操作を行います。
type AdminUserRepository struct {
	db *sql.DB
}

// NewAdminUserRepository はAdminUserRepositoryを作成します。
func NewAdminUserRepository(db *sql.DB) *AdminUserRepository {
	return &AdminUserRepository{db: db}
}

// FindByUsername はユーザー名で有効な管理者を検索します。
func (r *AdminUserRepository) FindByUsername(username string) (*AdminUser, error) {
	row := r.db.QueryRow(
		`SELECT id, username, password_hash, is_active, otp_secret, otp_enabled, created_at, updated_at
		 FROM admin_users WHERE username = ? AND is_active = 1 LIMIT 1`, username,
	)
	return scanAdminUser(row)
}

// FindByID はIDで管理者を検索します（is_activeは問わない）。
func (r *AdminUserRepository) FindByID(id int64) (*AdminUser, error) {
	row := r.db.QueryRow(
		`SELECT id, username, password_hash, is_active, otp_secret, otp_enabled, created_at, updated_at
		 FROM admin_users WHERE id = ? LIMIT 1`, id,
	)
	return scanAdminUser(row)
}

// All は全管理者をユーザー名順で返します（passwordは除く）。
func (r *AdminUserRepository) All() ([]AdminUser, error) {
	rows, err := r.db.Query(
		`SELECT id, username, '' AS password_hash, is_active, otp_secret, otp_enabled, created_at, updated_at
		 FROM admin_users ORDER BY username ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("管理者一覧取得失敗: %w", err)
	}
	defer rows.Close()

	var admins []AdminUser
	for rows.Next() {
		var a AdminUser
		var active, otpEnabled int
		if err := rows.Scan(&a.ID, &a.Username, &a.PasswordHash, &active, &a.OTPSecret, &otpEnabled, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.IsActive = active == 1
		a.OTPEnabled = otpEnabled == 1
		admins = append(admins, a)
	}
	return admins, rows.Err()
}

// CountActive は有効な管理者数を返します。
func (r *AdminUserRepository) CountActive() (int, error) {
	var n int
	err := r.db.QueryRow(`SELECT COUNT(*) FROM admin_users WHERE is_active = 1`).Scan(&n)
	return n, err
}

// Create は新しい管理者を作成しIDを返します。
func (r *AdminUserRepository) Create(username, passwordHash string) (int64, error) {
	res, err := r.db.Exec(
		`INSERT INTO admin_users (username, password_hash, is_active, otp_secret, otp_enabled) VALUES (?, ?, 1, NULL, 0)`,
		username, passwordHash,
	)
	if err != nil {
		return 0, fmt.Errorf("管理者作成失敗: %w", err)
	}
	return res.LastInsertId()
}

// UpdatePassword はパスワードを更新します。
func (r *AdminUserRepository) UpdatePassword(id int64, passwordHash string) error {
	_, err := r.db.Exec(
		`UPDATE admin_users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		passwordHash, id,
	)
	return err
}

// SetOTP はOTPシークレットと有効フラグを更新します。
func (r *AdminUserRepository) SetOTP(id int64, secret *string, enabled bool) error {
	_, err := r.db.Exec(
		`UPDATE admin_users SET otp_secret = ?, otp_enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		secret, boolToInt(enabled), id,
	)
	return err
}

func scanAdminUser(row *sql.Row) (*AdminUser, error) {
	var a AdminUser
	var active, otpEnabled int
	err := row.Scan(&a.ID, &a.Username, &a.PasswordHash, &active, &a.OTPSecret, &otpEnabled, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.IsActive = active == 1
	a.OTPEnabled = otpEnabled == 1
	return &a, nil
}
