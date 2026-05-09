package repository

import (
	"database/sql"
	"fmt"
)

// PublishDeniedIPRepository はmediamtx_publish_denied_ipsの操作を行います。
type PublishDeniedIPRepository struct {
	db *sql.DB
}

// NewPublishDeniedIPRepository はPublishDeniedIPRepositoryを作成します。
func NewPublishDeniedIPRepository(db *sql.DB) *PublishDeniedIPRepository {
	return &PublishDeniedIPRepository{db: db}
}

// ListByUser はユーザーのpublish拒否IPリストを返します。
func (r *PublishDeniedIPRepository) ListByUser(userID int64) ([]string, error) {
	rows, err := r.db.Query(
		`SELECT ip_address FROM mediamtx_publish_denied_ips WHERE user_id = ? ORDER BY ip_address ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("publish拒否IP取得失敗: %w", err)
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

// IsDeniedForUser はIPがユーザーに対してpublish拒否されているか確認します。
func (r *PublishDeniedIPRepository) IsDeniedForUser(userID int64, ip string) (bool, error) {
	var n int
	err := r.db.QueryRow(
		`SELECT 1 FROM mediamtx_publish_denied_ips WHERE user_id = ? AND ip_address = ? LIMIT 1`,
		userID, ip,
	).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// Replace はユーザーのpublish拒否IPをトランザクションで置き換えます。
func (r *PublishDeniedIPRepository) Replace(userID int64, ips []string) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(`DELETE FROM mediamtx_publish_denied_ips WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("publish拒否IP削除失敗: %w", err)
	}

	for _, ip := range ips {
		if _, err := tx.Exec(
			`INSERT INTO mediamtx_publish_denied_ips (user_id, ip_address) VALUES (?, ?)`,
			userID, ip,
		); err != nil {
			return fmt.Errorf("publish拒否IP挿入失敗: %w", err)
		}
	}

	return tx.Commit()
}
