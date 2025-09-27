<?php
declare(strict_types=1);

namespace MediamtxAuth\Database;

use MediamtxAuth\Support\Logger;
use PDO;
use PDOException;
use RuntimeException;

final class Database
{
    private static ?PDO $connection = null;

    /**
     * @param array{host:string,port:int|string,name:string,user:string,pass:string,charset?:string,options?:array<string|int,mixed>} $config
     */
    public static function getInstance(array $config, Logger $logger): PDO
    {
        if (self::$connection instanceof PDO) {
            return self::$connection;
        }

        if (!extension_loaded('pdo_mysql')) {
            throw new RuntimeException('PDO MySQL 拡張が有効化されていません。');
        }

        $host = $config['host'] ?? '127.0.0.1';
        $port = (int) ($config['port'] ?? 3306);
        $dbname = $config['name'] ?? '';
        $charset = $config['charset'] ?? 'utf8mb4';
        $user = $config['user'] ?? '';
        $pass = $config['pass'] ?? '';

        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $host, $port, $dbname, $charset);

        $defaults = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ];

        $options = $defaults;
        if (isset($config['options']) && is_array($config['options'])) {
            // merge without losing numeric keys
            foreach ($config['options'] as $key => $value) {
                $options[$key] = $value;
            }
        }

        try {
            $pdo = new PDO($dsn, $user, $pass, $options);
            $pdo->exec('SET SESSION sql_mode = "STRICT_TRANS_TABLES"');
        } catch (PDOException $e) {
            $logger->error('データベース接続に失敗しました。', ['error' => $e->getMessage()]);
            throw new RuntimeException('データベース接続に失敗しました。設定を確認してください。');
        }

        self::$connection = $pdo;
        return self::$connection;
    }
}
