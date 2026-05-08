<?php
declare(strict_types=1);

namespace MediamtxAuth\Database;

use PDO;
use PDOException;

final class SchemaManager
{
    public static function migrate(PDO $pdo): void
    {
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS admin_users (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(128) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                is_active TINYINT(1) NOT NULL DEFAULT 1,
                otp_secret VARCHAR(64) DEFAULT NULL,
                otp_enabled TINYINT(1) NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec('ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS otp_secret VARCHAR(64) DEFAULT NULL');
        $pdo->exec('ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS otp_enabled TINYINT(1) NOT NULL DEFAULT 0');

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS mediamtx_users (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(128) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                allow_anonymous TINYINT(1) NOT NULL DEFAULT 0,
                is_active TINYINT(1) NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                INDEX idx_mediamtx_users_anonymous_active (allow_anonymous, is_active, id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS mediamtx_user_ips (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                user_id INT UNSIGNED NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                CONSTRAINT fk_user_ips_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE,
                INDEX idx_user_ips_user_id (user_id),
                INDEX idx_user_ips_user_ip (user_id, ip_address)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS mediamtx_publish_denied_ips (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                user_id INT UNSIGNED NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                CONSTRAINT fk_publish_denied_ips_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE,
                INDEX idx_publish_denied_ips_user_id (user_id),
                INDEX idx_publish_denied_ips_user_ip (user_id, ip_address)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS mediamtx_permissions (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                user_id INT UNSIGNED NOT NULL,
                action ENUM("publish", "read", "playback", "api", "metrics", "pprof") NOT NULL,
                path VARCHAR(255) NOT NULL,
                is_regex TINYINT(1) NOT NULL DEFAULT 0,
                CONSTRAINT fk_permissions_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE CASCADE,
                INDEX idx_permissions_user_id (user_id),
                INDEX idx_permissions_user_action_path_regex (user_id, action, path, is_regex),
                INDEX idx_permissions_action_regex_path_user (action, is_regex, path, user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );
        
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS auth_logs (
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
                INDEX idx_auth_logs_occurred_at (occurred_at),
                INDEX idx_auth_logs_requested_username (requested_username),
                INDEX idx_auth_logs_success (success),
                INDEX idx_auth_logs_gateway_ip (gateway_ip),
                CONSTRAINT fk_auth_logs_user FOREIGN KEY (user_id) REFERENCES mediamtx_users(id) ON DELETE SET NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        try {
            $pdo->exec('ALTER TABLE auth_logs ADD COLUMN gateway_ip VARCHAR(45) DEFAULT NULL');
        } catch (PDOException $e) {
            // ignore duplicate column errors
        }

        self::ensureIndex($pdo, 'auth_logs', 'idx_auth_logs_gateway_ip', 'CREATE INDEX idx_auth_logs_gateway_ip ON auth_logs (gateway_ip)');
        self::ensureIndex($pdo, 'mediamtx_users', 'idx_mediamtx_users_anonymous_active', 'CREATE INDEX idx_mediamtx_users_anonymous_active ON mediamtx_users (allow_anonymous, is_active, id)');
        self::ensureIndex($pdo, 'mediamtx_user_ips', 'idx_user_ips_user_ip', 'CREATE INDEX idx_user_ips_user_ip ON mediamtx_user_ips (user_id, ip_address)');
        self::ensureIndex($pdo, 'mediamtx_publish_denied_ips', 'idx_publish_denied_ips_user_ip', 'CREATE INDEX idx_publish_denied_ips_user_ip ON mediamtx_publish_denied_ips (user_id, ip_address)');
        self::ensureIndex($pdo, 'mediamtx_permissions', 'idx_permissions_user_action_path_regex', 'CREATE INDEX idx_permissions_user_action_path_regex ON mediamtx_permissions (user_id, action, path, is_regex)');
        self::ensureIndex($pdo, 'mediamtx_permissions', 'idx_permissions_action_regex_path_user', 'CREATE INDEX idx_permissions_action_regex_path_user ON mediamtx_permissions (action, is_regex, path, user_id)');
    }

    private static function ensureIndex(PDO $pdo, string $tableName, string $indexName, string $createSql): void
    {
        $stmt = $pdo->prepare(
            'SELECT 1 FROM information_schema.statistics '
            . 'WHERE table_schema = DATABASE() AND table_name = :table_name AND index_name = :index_name LIMIT 1'
        );
        $stmt->execute(['table_name' => $tableName, 'index_name' => $indexName]);
        if ($stmt->fetchColumn() !== false) {
            return;
        }

        try {
            $pdo->exec($createSql);
        } catch (PDOException $e) {
            // ignore duplicate index errors from concurrent requests
        }
    }
}
