package repository

import (
	"database/sql"
	"fmt"
)

// Permission はmediamtx_permissionsテーブルの行を表します。
type Permission struct {
	ID      int64
	UserID  int64
	Action  string
	Path    string
	IsRegex bool
}

// PermissionRepository はmediamtx_permissionsの操作を行います。
type PermissionRepository struct {
	db *sql.DB
}

// NewPermissionRepository はPermissionRepositoryを作成します。
func NewPermissionRepository(db *sql.DB) *PermissionRepository {
	return &PermissionRepository{db: db}
}

// ListByUser はユーザーIDに紐づくパーミッション一覧を返します。
func (r *PermissionRepository) ListByUser(userID int64) ([]Permission, error) {
	rows, err := r.db.Query(
		`SELECT id, user_id, action, path, is_regex FROM mediamtx_permissions WHERE user_id = ? ORDER BY id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("パーミッション取得失敗: %w", err)
	}
	defer rows.Close()

	var perms []Permission
	for rows.Next() {
		var p Permission
		var isRegex int
		if err := rows.Scan(&p.ID, &p.UserID, &p.Action, &p.Path, &isRegex); err != nil {
			return nil, err
		}
		p.IsRegex = isRegex == 1
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

// HasDirectPermission はユーザー・action・pathの直接マッチを確認します。
func (r *PermissionRepository) HasDirectPermission(userID int64, action, path string) (bool, error) {
	var n int
	err := r.db.QueryRow(
		`SELECT 1 FROM mediamtx_permissions
		 WHERE user_id = ? AND action = ? AND path IN ('', ?) AND (path = '' OR is_regex = 0) LIMIT 1`,
		userID, action, path,
	).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// RegexPermissionsByUserAction はユーザー・actionの正規表現パーミッションを全て返します。
func (r *PermissionRepository) RegexPermissionsByUserAction(userID int64, action string) ([]string, error) {
	rows, err := r.db.Query(
		`SELECT path FROM mediamtx_permissions
		 WHERE user_id = ? AND action = ? AND is_regex = 1 AND path <> ''`,
		userID, action,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, rows.Err()
}

// HasNonAnonymousExactPath は非匿名ユーザーが指定actionの完全一致pathを持つか確認します。
func (r *PermissionRepository) HasNonAnonymousExactPath(action, path string) (bool, error) {
	var n int
	err := r.db.QueryRow(
		`SELECT 1 FROM mediamtx_permissions p
		 INNER JOIN mediamtx_users u ON u.id = p.user_id
		 WHERE u.allow_anonymous = 0 AND p.action = ? AND p.is_regex = 0 AND p.path <> '' AND p.path = ?
		 LIMIT 1`,
		action, path,
	).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// NonAnonymousRegexPathsByAction は非匿名ユーザーの正規表現pathを全て返します。
func (r *PermissionRepository) NonAnonymousRegexPathsByAction(action string) ([]string, error) {
	rows, err := r.db.Query(
		`SELECT p.path FROM mediamtx_permissions p
		 INNER JOIN mediamtx_users u ON u.id = p.user_id
		 WHERE u.allow_anonymous = 0 AND p.action = ? AND p.is_regex = 1 AND p.path <> ''`,
		action,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, rows.Err()
}

// Replace はユーザーのパーミッションをトランザクションで置き換えます。
func (r *PermissionRepository) Replace(userID int64, perms []Permission) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(`DELETE FROM mediamtx_permissions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("パーミッション削除失敗: %w", err)
	}

	for _, p := range perms {
		if _, err := tx.Exec(
			`INSERT INTO mediamtx_permissions (user_id, action, path, is_regex) VALUES (?, ?, ?, ?)`,
			userID, p.Action, p.Path, boolToInt(p.IsRegex),
		); err != nil {
			return fmt.Errorf("パーミッション挿入失敗: %w", err)
		}
	}

	return tx.Commit()
}
