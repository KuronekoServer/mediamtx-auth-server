<?php
declare(strict_types=1);

namespace MediamtxAuth\Support;

use Throwable;

final class RedisAuthCache
{
    private ?RedisClient $redis;
    private Logger $logger;
    private string $prefix;
    private string $keySecret;
    private int $ttl;
    private ?string $version = null;

    private function __construct(?RedisClient $redis, Logger $logger, string $prefix, string $keySecret, int $ttl)
    {
        $this->redis = $redis;
        $this->logger = $logger;
        $this->prefix = $prefix;
        $this->keySecret = $keySecret;
        $this->ttl = $ttl;
    }

    /**
     * @param array<string,mixed> $config
     */
    public static function fromConfig(array $config, Logger $logger): self
    {
        $redisConfig = isset($config['redis']) && is_array($config['redis']) ? $config['redis'] : [];
        $enabled = !empty($redisConfig['enabled']);
        $ttl = max(0, min(300, (int) ($redisConfig['auth_cache_ttl'] ?? 10)));
        $prefix = (string) ($redisConfig['prefix'] ?? 'mediamtx_auth:');
        $keySecret = self::resolveKeySecret($config, $redisConfig, $prefix);

        if (!$enabled || $ttl === 0) {
            return new self(null, $logger, $prefix, $keySecret, 0);
        }

        if (!function_exists('stream_socket_client')) {
            $logger->warn('Redis キャッシュは有効ですが PHP のストリームソケットが利用できません。');
            return new self(null, $logger, $prefix, $keySecret, 0);
        }

        try {
            $host = (string) ($redisConfig['host'] ?? '127.0.0.1');
            $port = (int) ($redisConfig['port'] ?? 6379);
            $timeout = (float) ($redisConfig['timeout'] ?? 0.2);
            $redis = RedisClient::connect($host, $port, $timeout);

            $password = $redisConfig['password'] ?? null;
            if ($password !== null && $password !== '') {
                $username = (string) ($redisConfig['username'] ?? '');
                $redis->auth($username !== '' ? $username : null, (string) $password);
            }

            $database = (int) ($redisConfig['database'] ?? 0);
            if ($database > 0) {
                $redis->select($database);
            }

            return new self($redis, $logger, $prefix, $keySecret, $ttl);
        } catch (Throwable $e) {
            $logger->warn('Redis キャッシュに接続できません。DB認証へフォールバックします。', ['error' => $e->getMessage()]);
            return new self(null, $logger, $prefix, $keySecret, 0);
        }
    }

    /**
     * @param array<string,mixed> $config
     * @return array<string,mixed>
     */
    public static function diagnose(array $config): array
    {
        $redisConfig = isset($config['redis']) && is_array($config['redis']) ? $config['redis'] : [];
        $enabled = !empty($redisConfig['enabled']);
        $host = (string) ($redisConfig['host'] ?? '127.0.0.1');
        $port = (int) ($redisConfig['port'] ?? 6379);
        $database = (int) ($redisConfig['database'] ?? 0);
        $prefix = (string) ($redisConfig['prefix'] ?? 'mediamtx_auth:');
        $ttl = max(0, min(300, (int) ($redisConfig['auth_cache_ttl'] ?? 10)));

        $result = [
            'enabled' => $enabled,
            'host' => $host,
            'port' => $port,
            'database' => $database,
            'prefix' => $prefix,
            'auth_cache_ttl' => $ttl,
            'password_configured' => isset($redisConfig['password']) && $redisConfig['password'] !== '',
            'username_configured' => isset($redisConfig['username']) && $redisConfig['username'] !== '',
            'client_available' => function_exists('stream_socket_client'),
            'client_name' => 'PHP stream socket',
            'connected' => false,
            'authenticated' => false,
            'database_selected' => false,
            'ping_ok' => false,
            'write_ok' => false,
            'delete_ok' => false,
            'message' => '',
            'error' => null,
        ];

        if (!$enabled) {
            $result['message'] = 'Redis キャッシュは無効です。';
            return $result;
        }

        if (!$result['client_available']) {
            $result['message'] = 'PHP のストリームソケットが利用できません。';
            return $result;
        }

        try {
            $timeout = (float) ($redisConfig['timeout'] ?? 0.2);
            $redis = RedisClient::connect($host, $port, $timeout);
            $result['connected'] = true;

            $password = $redisConfig['password'] ?? null;
            if ($password !== null && $password !== '') {
                $username = (string) ($redisConfig['username'] ?? '');
                $redis->auth($username !== '' ? $username : null, (string) $password);
            }
            $result['authenticated'] = true;

            if ($database > 0) {
                $redis->select($database);
            }
            $result['database_selected'] = true;

            $result['ping_ok'] = $redis->ping();

            $testKey = $prefix . 'diagnostic:' . bin2hex(random_bytes(8));
            $testValue = bin2hex(random_bytes(8));
            $redis->setex($testKey, 5, $testValue);
            $result['write_ok'] = $redis->get($testKey) === $testValue;
            $result['delete_ok'] = $redis->del($testKey) === 1;
            $result['message'] = ($result['ping_ok'] && $result['write_ok'])
                ? 'Redis へ正常に接続し、一時キーの読み書きに成功しました。'
                : 'Redis へ接続しましたが、一部の確認に失敗しました。';
        } catch (Throwable $e) {
            $result['message'] = 'Redis 接続確認に失敗しました。';
            $result['error'] = $e->getMessage();
        }

        return $result;
    }

    /**
     * @return array{id:int,username:string}|null
     */
    public function getSuccess(string $username, string $password, string $ip, string $action, string $path): ?array
    {
        if ($this->redis === null || $this->ttl === 0) {
            return null;
        }

        try {
            $encoded = $this->redis->get($this->buildAuthKey($username, $password, $ip, $action, $path));
        } catch (Throwable $e) {
            $this->disable($e);
            return null;
        }

        if (!is_string($encoded) || $encoded === '') {
            return null;
        }

        $decoded = json_decode($encoded, true);
        if (!is_array($decoded) || !isset($decoded['u'], $decoded['n'])) {
            return null;
        }

        return ['id' => (int) $decoded['u'], 'username' => (string) $decoded['n']];
    }

    /**
     * @param array<string,mixed> $user
     */
    public function putSuccess(string $username, string $password, string $ip, string $action, string $path, array $user): void
    {
        if ($this->redis === null || $this->ttl === 0 || !isset($user['id'], $user['username'])) {
            return;
        }

        $encoded = json_encode(['u' => (int) $user['id'], 'n' => (string) $user['username']], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded)) {
            return;
        }

        try {
            $this->redis->setex($this->buildAuthKey($username, $password, $ip, $action, $path), $this->ttl, $encoded);
        } catch (Throwable $e) {
            $this->disable($e);
        }
    }

    public function invalidate(): void
    {
        if ($this->redis === null) {
            return;
        }

        try {
            $this->redis->incr($this->prefix . 'version');
            $this->version = null;
        } catch (Throwable $e) {
            $this->disable($e);
        }
    }

    /**
     * @param array<string,mixed> $config
     * @param array<string,mixed> $redisConfig
     */
    private static function resolveKeySecret(array $config, array $redisConfig, string $prefix): string
    {
        $configured = (string) ($redisConfig['key_secret'] ?? '');
        if ($configured !== '') {
            return $configured;
        }

        $db = isset($config['db']) && is_array($config['db']) ? $config['db'] : [];
        return hash('sha256', implode('|', [
            $prefix,
            (string) ($db['host'] ?? ''),
            (string) ($db['name'] ?? ''),
            (string) ($db['user'] ?? ''),
            (string) ($db['pass'] ?? ''),
        ]));
    }

    private function buildAuthKey(string $username, string $password, string $ip, string $action, string $path): string
    {
        $digest = hash_hmac('sha256', implode("\n", [$username, $password, $ip, $action, $path]), $this->keySecret);
        return $this->prefix . 'auth:' . $this->getVersion() . ':' . $digest;
    }

    private function getVersion(): string
    {
        if ($this->version !== null || $this->redis === null) {
            return $this->version ?? '0';
        }

        try {
            $version = $this->redis->get($this->prefix . 'version');
            $this->version = $version !== null ? $version : '0';
            return $this->version;
        } catch (Throwable $e) {
            $this->disable($e);
            return '0';
        }
    }

    private function disable(Throwable $e): void
    {
        $this->logger->warn('Redis キャッシュ操作に失敗したため無効化しました。', ['error' => $e->getMessage()]);
        $this->redis = null;
        $this->ttl = 0;
        $this->version = null;
    }
}
