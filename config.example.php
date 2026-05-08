<?php
declare(strict_types=1);

/**
 * このファイルを config.php にコピーして、環境に合わせて値を変更してください。
 */
return [
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'name' => 'mediamtx_auth',
        'user' => 'mediamtx',
        'pass' => 'change-me',
        'charset' => 'utf8mb4',
        'options' => [
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ],
    ],
    'admin' => [
        'session_name' => 'mediamtx_admin',
        'csrf_token_name' => 'csrf_token',
        'require_https' => false,
        'cookie_lifetime' => 7200,
        'otp_issuer' => 'MediaMTX Admin',
    ],
    'security' => [
        'allowed_admin_origins' => [],
        'content_security_policy' => "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;",
        'max_payload_bytes' => 102400,
    ],
    'redis' => [
        'enabled' => false,
        'host' => '127.0.0.1',
        'port' => 6379,
        'timeout' => 0.2,
        'database' => 0,
        'username' => '',
        'password' => '',
        'prefix' => 'mediamtx_auth:',
        'auth_cache_ttl' => 10,
        'key_secret' => 'change-this-random-secret',
    ],
    'logging' => [
        'level' => 'error',
    ],
];
