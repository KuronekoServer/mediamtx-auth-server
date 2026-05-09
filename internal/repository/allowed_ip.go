package repository

import (
	"database/sql"
	"fmt"
)

// AllowedIPRepository はmediamtx_user_ipsの操作を行います。
type AllowedIPRepository struct {
	db *sql.DB
}

// NewAllowedIPRepository はAllowedIPRepositoryを作成します。
func NewAllowedIPRepository(db *sql.DB) *AllowedIPRepository {
	return &AllowedIPRepository{db: db}
}

// ListByUser はユーザーの許可IPリストを返します。
func (r *AllowedIPRepository) ListByUser(userID int64) ([]string, error) {
	rows, err := r.db.Query(
		`SELECT ip_address FROM mediamtx_user_ips WHERE user_id = ? ORDER BY ip_address ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("許可IP取得失敗: %w", err)
	}
	defer rows.Close()

	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}

// AllowsForUser はIPがユーザーに対して許可されているか確認します。
// 許可IPが1件も登録されていない場合は全IPを許可します。
func (r *AllowedIPRepository) AllowsForUser(userID int64, ip string) (bool, error) {
	// 完全一致
	var n int
	err := r.db.QueryRow(
		`SELECT 1 FROM mediamtx_user_ips WHERE user_id = ? AND ip_address = ? LIMIT 1`,
		userID, ip,
	).Scan(&n)
	if err == nil {
		return true, nil
	}
	if err != sql.ErrNoRows {
		return false, err
	}

	// IPが1件も登録されていない場合は全許可
	err = r.db.QueryRow(
		`SELECT 1 FROM mediamtx_user_ips WHERE user_id = ? LIMIT 1`, userID,
	).Scan(&n)
	if err == sql.ErrNoRows {
		return true, nil // IPリスト空 = 全許可
	}
	return false, err
}

// Replace はユーザーの許可IPをトランザクションで置き換えます。
func (r *AllowedIPRepository) Replace(userID int64, ips []string) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(`DELETE FROM mediamtx_user_ips WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("許可IP削除失敗: %w", err)
	}

	for _, ip := range ips {
		if _, err := tx.Exec(
			`INSERT INTO mediamtx_user_ips (user_id, ip_address) VALUES (?, ?)`,
			userID, ip,
		); err != nil {
			return fmt.Errorf("許可IP挿入失敗: %w", err)
		}
	}

	return tx.Commit()
}
