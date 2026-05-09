package db

import (
	"database/sql"
	"fmt"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/config"
	_ "github.com/go-sql-driver/mysql"
)

// Open はMySQL接続を開き、接続確認(Ping)を行います。
func Open(cfg *config.DBConfig) (*sql.DB, error) {
	dsn := fmt.Sprintf(
		"%s:%s@tcp(%s:%d)/%s?charset=%s&parseTime=true&loc=Local&multiStatements=true",
		cfg.User, cfg.Pass, cfg.Host, cfg.Port, cfg.Name, cfg.Charset,
	)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("MySQL接続オープンに失敗しました: %w", err)
	}

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("MySQL Pingに失敗しました: %w", err)
	}

	// 接続プール設定
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)

	return db, nil
}
