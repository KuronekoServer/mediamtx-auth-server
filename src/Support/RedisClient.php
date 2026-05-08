<?php
declare(strict_types=1);

namespace MediamtxAuth\Support;

use RuntimeException;

final class RedisClient
{
    private const MAX_BULK_BYTES = 1048576;

    /** @var resource */
    private $socket;

    /**
     * @param resource $socket
     */
    private function __construct($socket)
    {
        $this->socket = $socket;
    }

    public static function connect(string $host, int $port, float $timeout): self
    {
        if (!function_exists('stream_socket_client')) {
            throw new RuntimeException('stream_socket_client が利用できません。');
        }

        $errorCode = 0;
        $errorMessage = '';
        $socket = @stream_socket_client(
            sprintf('tcp://%s:%d', $host, $port),
            $errorCode,
            $errorMessage,
            max(0.1, $timeout)
        );

        if (!is_resource($socket)) {
            throw new RuntimeException($errorMessage !== '' ? $errorMessage : 'Redis ソケット接続に失敗しました。');
        }

        $timeout = max(0.1, $timeout);
        stream_set_timeout($socket, (int) floor($timeout), (int) (($timeout - floor($timeout)) * 1000000));
        return new self($socket);
    }

    public function auth(?string $username, string $password): void
    {
        if ($username !== null && $username !== '') {
            $this->command('AUTH', $username, $password);
            return;
        }

        $this->command('AUTH', $password);
    }

    public function select(int $database): void
    {
        $this->command('SELECT', (string) $database);
    }

    public function ping(): bool
    {
        $response = $this->command('PING');
        return $response === 'PONG' || $response === true;
    }

    public function get(string $key): ?string
    {
        $response = $this->command('GET', $key);
        if ($response === null) {
            return null;
        }

        return is_string($response) ? $response : (string) $response;
    }

    public function setex(string $key, int $ttl, string $value): void
    {
        $this->command('SETEX', $key, (string) $ttl, $value);
    }

    public function del(string $key): int
    {
        return (int) $this->command('DEL', $key);
    }

    public function incr(string $key): int
    {
        return (int) $this->command('INCR', $key);
    }

    public function __destruct()
    {
        if (is_resource($this->socket)) {
            fclose($this->socket);
        }
    }

    /**
     * @return mixed
     */
    private function command(string ...$parts)
    {
        $payload = '*' . count($parts) . "\r\n";
        foreach ($parts as $part) {
            $payload .= '$' . strlen($part) . "\r\n" . $part . "\r\n";
        }

        $remaining = strlen($payload);
        $offset = 0;
        while ($remaining > 0) {
            $written = fwrite($this->socket, substr($payload, $offset, $remaining));
            if ($written === false || $written === 0) {
                throw new RuntimeException('Redis コマンドの送信に失敗しました。');
            }
            $offset += $written;
            $remaining -= $written;
        }

        return $this->readResponse();
    }

    /**
     * @return mixed
     */
    private function readResponse()
    {
        $prefix = fgetc($this->socket);
        if ($prefix === false) {
            throw new RuntimeException('Redis 応答を読み取れません。');
        }

        switch ($prefix) {
            case '+':
                return $this->readLine();
            case '-':
                throw new RuntimeException($this->readLine());
            case ':':
                return (int) $this->readLine();
            case '$':
                $length = (int) $this->readLine();
                if ($length < 0) {
                    return null;
                }
                if ($length > self::MAX_BULK_BYTES) {
                    throw new RuntimeException('Redis bulk 応答が大きすぎます。');
                }
                return $this->readBulkString($length);
            case '*':
                $count = (int) $this->readLine();
                if ($count < 0) {
                    return null;
                }
                $items = [];
                for ($index = 0; $index < $count; ++$index) {
                    $items[] = $this->readResponse();
                }
                return $items;
        }

        throw new RuntimeException('Redis 応答形式が不正です。');
    }

    private function readLine(): string
    {
        $line = stream_get_line($this->socket, 1048576, "\r\n");
        if ($line === false) {
            throw new RuntimeException('Redis 応答行を読み取れません。');
        }
        return $line;
    }

    private function readBulkString(int $length): string
    {
        $remaining = $length + 2;
        $buffer = '';

        while ($remaining > 0) {
            $chunk = fread($this->socket, $remaining);
            if ($chunk === false || $chunk === '') {
                throw new RuntimeException('Redis bulk 応答を読み取れません。');
            }
            $buffer .= $chunk;
            $remaining -= strlen($chunk);
        }

        return substr($buffer, 0, $length);
    }
}
