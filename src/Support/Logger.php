<?php
declare(strict_types=1);

namespace MediamtxAuth\Support;

final class Logger
{
    /** @var array<string,int> */
    private const LEVEL_MAP = [
        'error' => 0,
        'warn'  => 1,
        'info'  => 2,
        'debug' => 3,
    ];

    private int $threshold;

    public function __construct(string $level = 'info')
    {
        $normalized = strtolower($level);
        $this->threshold = self::LEVEL_MAP[$normalized] ?? self::LEVEL_MAP['info'];
    }

    public function log(string $level, string $message, array $context = []): void
    {
        $normalized = strtolower($level);
        $rank = self::LEVEL_MAP[$normalized] ?? self::LEVEL_MAP['info'];
        if ($rank > $this->threshold) {
            return;
        }

        $context = $this->sanitizeContext($context);
        $line = sprintf(
            '[%s] %s %s',
            gmdate('c'),
            strtoupper($normalized),
            $message
        );

        if ($context !== []) {
            $encoded = json_encode($context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($encoded !== false) {
                $line .= ' ' . $encoded;
            }
        }

        error_log($line);
    }

    public function error(string $message, array $context = []): void
    {
        $this->log('error', $message, $context);
    }

    public function warn(string $message, array $context = []): void
    {
        $this->log('warn', $message, $context);
    }

    public function info(string $message, array $context = []): void
    {
        $this->log('info', $message, $context);
    }

    public function debug(string $message, array $context = []): void
    {
        $this->log('debug', $message, $context);
    }

    /**
     * @param array<string,mixed> $context
     * @return array<string,mixed>
     */
    private function sanitizeContext(array $context): array
    {
        foreach ($context as $key => $value) {
            if (is_string($value) && $this->looksSensitive($key)) {
                $context[$key] = '***';
            } elseif (is_array($value)) {
                $context[$key] = $this->sanitizeContext($value);
            }
        }
        return $context;
    }

    private function looksSensitive(string $key): bool
    {
        return (bool) preg_match('/pass|secret|token/i', $key);
    }
}
