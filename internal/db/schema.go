package db

import (
	"database/sql"
	"fmt"
)

// Migrate はテーブルが存在しない場合に作成し、必要なカラム・インデックスを追加します。
func Migrate(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS admin_users (
			id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(128) NOT NULL UNIQUE,
			password_hash VARCHAR(255) NOT NULL,
			is_active TINYINT(1) NOT NULL DEFAULT 1,
			otp_secret VARCHAR(64) DEFAULT NULL,
			otp_enabled TINYINT(1) NOT NULL DEFAULT 0,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS mediamtx_users (
			id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(128) NOT NULL UNIQUE,
			password_hash VARCHAR(255) NOT NULL,
			allow_anonymous TINYINT(1) NOT NULL DEFAULT 0,
			is_active TINYINT(1) NOT NULL DEFAULT 1,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS mediamtx_user_ips (
			id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			user_id INT UNSIGNED NOT NULL,
			ip_address VARCHAR(45) NOT NULL,
			CONSTRAINT fk_user_ips_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS mediamtx_publish_denied_ips (
			id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			user_id INT UNSIGNED NOT NULL,
			ip_address VARCHAR(45) NOT NULL,
			CONSTRAINT fk_publish_denied_ips_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS mediamtx_permissions (
			id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			user_id INT UNSIGNED NOT NULL,
			action ENUM('publish','read','playback','api','metrics','pprof') NOT NULL,
			path VARCHAR(255) NOT NULL,
			is_regex TINYINT(1) NOT NULL DEFAULT 0,
			CONSTRAINT fk_permissions_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_logs (
			id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
			requested_username VARCHAR(128) NOT NULL,
			resolved_username VARCHAR(128) DEFAULT NULL,
			user_id INT UNSIGNED DEFAULT NULL,
			action VARCHAR(32) NOT NULL,
			path VARCHAR(255) NOT NULL,
			ip_address VARCHAR(45) NOT NULL,
			gateway_ip VARCHAR(45) DEFAULT NULL,
			status_code SMALLINT UNSIGNED NOT NULL,
			success TINYINT(1) NOT NULL DEFAULT 0,
			reason VARCHAR(64) NOT NULL,
			details TEXT DEFAULT NULL,
			occurred_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT fk_auth_logs_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE SET NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("マイグレーション失敗: %w", err)
		}
	}

	// オプションのALTER / CREATE INDEX（既存カラム・インデックスがあれば無視）
	optionals := []string{
		`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS otp_secret VARCHAR(64) DEFAULT NULL`,
		`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS otp_enabled TINYINT(1) NOT NULL DEFAULT 0`,
		`ALTER TABLE auth_logs ADD COLUMN IF NOT EXISTS gateway_ip VARCHAR(45) DEFAULT NULL`,
	}
	for _, stmt := range optionals {
		// エラーは無視（既存の場合）
		db.Exec(stmt) //nolint:errcheck
	}

	indexes := []struct {
		table string
		name  string
		ddl   string
	}{
		{"auth_logs", "idx_auth_logs_occurred_at", "CREATE INDEX idx_auth_logs_occurred_at ON auth_logs (occurred_at)"},
		{"auth_logs", "idx_auth_logs_requested_username", "CREATE INDEX idx_auth_logs_requested_username ON auth_logs (requested_username)"},
		{"auth_logs", "idx_auth_logs_success", "CREATE INDEX idx_auth_logs_success ON auth_logs (success)"},
		{"auth_logs", "idx_auth_logs_gateway_ip", "CREATE INDEX idx_auth_logs_gateway_ip ON auth_logs (gateway_ip)"},
		{"mediamtx_users", "idx_mediamtx_users_anonymous_active", "CREATE INDEX idx_mediamtx_users_anonymous_active ON mediamtx_users (allow_anonymous, is_active, id)"},
		{"mediamtx_user_ips", "idx_user_ips_user_id", "CREATE INDEX idx_user_ips_user_id ON mediamtx_user_ips (user_id)"},
		{"mediamtx_user_ips", "idx_user_ips_user_ip", "CREATE INDEX idx_user_ips_user_ip ON mediamtx_user_ips (user_id, ip_address)"},
		{"mediamtx_publish_denied_ips", "idx_publish_denied_ips_user_id", "CREATE INDEX idx_publish_denied_ips_user_id ON mediamtx_publish_denied_ips (user_id)"},
		{"mediamtx_publish_denied_ips", "idx_publish_denied_ips_user_ip", "CREATE INDEX idx_publish_denied_ips_user_ip ON mediamtx_publish_denied_ips (user_id, ip_address)"},
		{"mediamtx_permissions", "idx_permissions_user_id", "CREATE INDEX idx_permissions_user_id ON mediamtx_permissions (user_id)"},
		{"mediamtx_permissions", "idx_permissions_user_action_path_regex", "CREATE INDEX idx_permissions_user_action_path_regex ON mediamtx_permissions (user_id, action, path, is_regex)"},
		{"mediamtx_permissions", "idx_permissions_action_regex_path_user", "CREATE INDEX idx_permissions_action_regex_path_user ON mediamtx_permissions (action, is_regex, path, user_id)"},
	}

	for _, idx := range indexes {
		ensureIndex(db, idx.table, idx.name, idx.ddl)
	}

	return nil
}

func ensureIndex(db *sql.DB, tableName, indexName, createSQL string) {
	var exists int
	row := db.QueryRow(
		`SELECT 1 FROM information_schema.statistics
		 WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ? LIMIT 1`,
		tableName, indexName,
	)
	if err := row.Scan(&exists); err == nil {
		return // 既に存在する
	}
	db.Exec(createSQL) //nolint:errcheck
}
