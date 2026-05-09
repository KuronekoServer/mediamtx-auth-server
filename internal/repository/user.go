package repository

import (
	"database/sql"
	"fmt"
	"time"
)

// User はmediamtx_usersテーブルの行を表します。
type User struct {
	ID             int64
	Username       string
	PasswordHash   string
	AllowAnonymous bool
	IsActive       bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// UserRepository はmediamtx_usersの操作を行います。
type UserRepository struct {
	db *sql.DB
}

// NewUserRepository はUserRepositoryを作成します。
func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{db: db}
}

// All は全ユーザーをユーザー名順で返します。
func (r *UserRepository) All() ([]User, error) {
	rows, err := r.db.Query(
		`SELECT id, username, password_hash, allow_anonymous, is_active, created_at, updated_at
		 FROM mediamtx_users ORDER BY username ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("全ユーザー取得失敗: %w", err)
	}
	defer rows.Close()
	return scanUsers(rows)
}

// FindByID はIDでユーザーを検索します。
func (r *UserRepository) FindByID(id int64) (*User, error) {
	row := r.db.QueryRow(
		`SELECT id, username, password_hash, allow_anonymous, is_active, created_at, updated_at
		 FROM mediamtx_users WHERE id = ? LIMIT 1`, id,
	)
	return scanUser(row)
}

// FindByUsername はユーザー名でユーザーを検索します。
func (r *UserRepository) FindByUsername(username string) (*User, error) {
	row := r.db.QueryRow(
		`SELECT id, username, password_hash, allow_anonymous, is_active, created_at, updated_at
		 FROM mediamtx_users WHERE username = ? LIMIT 1`, username,
	)
	return scanUser(row)
}

// FindFirstAnonymousActive は最初の匿名許可・有効ユーザーを返します。
func (r *UserRepository) FindFirstAnonymousActive() (*User, error) {
	row := r.db.QueryRow(
		`SELECT id, username, password_hash, allow_anonymous, is_active, created_at, updated_at
		 FROM mediamtx_users WHERE allow_anonymous = 1 AND is_active = 1 ORDER BY id ASC LIMIT 1`,
	)
	return scanUser(row)
}

// Create は新しいユーザーを作成し、IDを返します。
func (r *UserRepository) Create(username, passwordHash string, allowAnonymous, isActive bool) (int64, error) {
	res, err := r.db.Exec(
		`INSERT INTO mediamtx_users (username, password_hash, allow_anonymous, is_active) VALUES (?, ?, ?, ?)`,
		username, passwordHash, boolToInt(allowAnonymous), boolToInt(isActive),
	)
	if err != nil {
		return 0, fmt.Errorf("ユーザー作成失敗: %w", err)
	}
	return res.LastInsertId()
}

// Update はユーザー情報を更新します。passwordHashがnilの場合はパスワードを変更しません。
func (r *UserRepository) Update(id int64, username string, passwordHash *string, allowAnonymous, isActive bool) error {
	var err error
	if passwordHash != nil {
		_, err = r.db.Exec(
			`UPDATE mediamtx_users SET username=?, password_hash=?, allow_anonymous=?, is_active=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
			username, *passwordHash, boolToInt(allowAnonymous), boolToInt(isActive), id,
		)
	} else {
		_, err = r.db.Exec(
			`UPDATE mediamtx_users SET username=?, allow_anonymous=?, is_active=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
			username, boolToInt(allowAnonymous), boolToInt(isActive), id,
		)
	}
	if err != nil {
		return fmt.Errorf("ユーザー更新失敗: %w", err)
	}
	return nil
}

// Delete はユーザーを削除します。
func (r *UserRepository) Delete(id int64) error {
	_, err := r.db.Exec(`DELETE FROM mediamtx_users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("ユーザー削除失敗: %w", err)
	}
	return nil
}

func scanUsers(rows *sql.Rows) ([]User, error) {
	var users []User
	for rows.Next() {
		var u User
		var anon, active int
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &anon, &active, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.AllowAnonymous = anon == 1
		u.IsActive = active == 1
		users = append(users, u)
	}
	return users, rows.Err()
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	var anon, active int
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &anon, &active, &u.CreatedAt, &u.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.AllowAnonymous = anon == 1
	u.IsActive = active == 1
	return &u, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
