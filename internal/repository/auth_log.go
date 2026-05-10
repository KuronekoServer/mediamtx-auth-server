package repository

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AuthLog はauth_logsテーブルの行を表します。
type AuthLog struct {
	ID                int64
	RequestedUsername string
	ResolvedUsername  *string
	UserID            *int64
	Action            string
	Path              string
	IPAddress         string
	GatewayIP         *string
	StatusCode        int
	Success           bool
	Reason            string
	Details           *string
	OccurredAt        time.Time
}

// AuthLogInput は認証ログ記録の入力データです。
type AuthLogInput struct {
	RequestedUsername string
	ResolvedUsername  *string
	UserID            *int64
	Action            string
	Path              string
	IPAddress         string
	GatewayIP         *string
	StatusCode        int
	Success           bool
	Reason            string
	Details           map[string]any
}

// AuthLogRepository はauth_logsの操作を行います。
type AuthLogRepository struct {
	db *sql.DB
}

// NewAuthLogRepository はAuthLogRepositoryを作成します。
func NewAuthLogRepository(db *sql.DB) *AuthLogRepository {
	return &AuthLogRepository{db: db}
}

// Record は認証ログを非同期で挿入します。挿入失敗は無視します（認証フローを止めないため）。
func (r *AuthLogRepository) Record(input AuthLogInput) {
	go r.record(input)
}

func (r *AuthLogRepository) record(input AuthLogInput) {
	detailsJSON := (*string)(nil)
	if input.Details != nil {
		b, err := json.Marshal(input.Details)
		if err == nil {
			s := string(b)
			detailsJSON = &s
		}
	}

	action := truncate(strings.ToLower(strings.TrimSpace(input.Action)), 32)
	reason := truncate(strings.ToLower(strings.TrimSpace(input.Reason)), 64)
	if reason == "" {
		reason = "unknown"
	}

	r.db.Exec( //nolint:errcheck
		`INSERT INTO auth_logs
		 (requested_username, resolved_username, user_id, action, path, ip_address, gateway_ip, status_code, success, reason, details)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		truncate(input.RequestedUsername, 128),
		nullableStr(input.ResolvedUsername, 128),
		input.UserID,
		action,
		truncate(input.Path, 255),
		truncate(input.IPAddress, 45),
		nullableStr(input.GatewayIP, 45),
		input.StatusCode,
		boolToInt(input.Success),
		reason,
		detailsJSON,
	)
}

// LogFilter は認証ログのフィルタ条件です。
type LogFilter struct {
	Username  string
	Success   *bool
	Action    string
	Path      string
	Since     *time.Time
	GatewayIP string
}

// FindRecent はフィルタ条件に合致する最近のログを返します。
func (r *AuthLogRepository) FindRecent(filter LogFilter, limit, offset int) ([]AuthLog, error) {
	query, args := buildLogQuery(filter, limit, offset)
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("ログ取得失敗: %w", err)
	}
	defer rows.Close()
	return scanAuthLogs(rows)
}

// Count はフィルタ条件に合致するログ件数を返します。
func (r *AuthLogRepository) Count(filter LogFilter) (int, error) {
	conditions, args := buildFilterConditions(filter)
	sql := "SELECT COUNT(*) FROM auth_logs"
	if len(conditions) > 0 {
		sql += " WHERE " + strings.Join(conditions, " AND ")
	}
	var count int
	err := r.db.QueryRow(sql, args...).Scan(&count)
	return count, err
}

// PruneOlderThan は指定時刻より古いログを削除し、削除件数を返します。
func (r *AuthLogRepository) PruneOlderThan(threshold time.Time) (int64, error) {
	res, err := r.db.Exec(`DELETE FROM auth_logs WHERE occurred_at < ?`, threshold.Format("2006-01-02 15:04:05"))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func buildLogQuery(filter LogFilter, limit, offset int) (string, []any) {
	conditions, args := buildFilterConditions(filter)
	q := `SELECT id, requested_username, resolved_username, user_id, action, path, ip_address, gateway_ip, status_code, success, reason, details, occurred_at FROM auth_logs`
	if len(conditions) > 0 {
		q += " WHERE " + strings.Join(conditions, " AND ")
	}
	q += " ORDER BY occurred_at DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)
	return q, args
}

func buildFilterConditions(filter LogFilter) ([]string, []any) {
	var conditions []string
	var args []any

	if filter.Username != "" {
		conditions = append(conditions, "(requested_username LIKE ? OR resolved_username LIKE ?)")
		like := "%" + filter.Username + "%"
		args = append(args, like, like)
	}
	if filter.Success != nil {
		conditions = append(conditions, "success = ?")
		args = append(args, boolToInt(*filter.Success))
	}
	if filter.Action != "" {
		conditions = append(conditions, "action LIKE ?")
		args = append(args, "%"+filter.Action+"%")
	}
	if filter.Path != "" {
		conditions = append(conditions, "path LIKE ?")
		args = append(args, "%"+filter.Path+"%")
	}
	if filter.Since != nil {
		conditions = append(conditions, "occurred_at >= ?")
		args = append(args, filter.Since.Format("2006-01-02 15:04:05"))
	}
	if filter.GatewayIP != "" {
		conditions = append(conditions, "gateway_ip LIKE ?")
		args = append(args, "%"+filter.GatewayIP+"%")
	}
	return conditions, args
}

func scanAuthLogs(rows *sql.Rows) ([]AuthLog, error) {
	var logs []AuthLog
	for rows.Next() {
		var l AuthLog
		var success int
		if err := rows.Scan(
			&l.ID, &l.RequestedUsername, &l.ResolvedUsername, &l.UserID,
			&l.Action, &l.Path, &l.IPAddress, &l.GatewayIP,
			&l.StatusCode, &success, &l.Reason, &l.Details, &l.OccurredAt,
		); err != nil {
			return nil, err
		}
		l.Success = success == 1
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) > max {
		return string(runes[:max])
	}
	return s
}

func nullableStr(s *string, max int) *string {
	if s == nil || *s == "" {
		return nil
	}
	t := truncate(*s, max)
	return &t
}
