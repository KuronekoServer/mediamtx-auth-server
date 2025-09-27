<?php
declare(strict_types=1);

namespace MediamtxAuth\Security;

use MediamtxAuth\Support\Logger;
use RuntimeException;

final class Security
{
    /** @var array<string,mixed> */
    private array $config;
    private string $context;
    private Logger $logger;

    /**
     * @param array<string,mixed> $config
     */
    public function __construct(array $config, string $context, Logger $logger)
    {
        $this->config = $config;
        $this->context = $context;
        $this->logger = $logger;
    }

    public function applyHttpHeaders(): void
    {
        header('X-Frame-Options: SAMEORIGIN');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

        if ($this->context === 'admin') {
            header('Cache-Control: no-store, no-cache, must-revalidate');
            header('Pragma: no-cache');
        }

        $csp = (string) ($this->config['security']['content_security_policy'] ?? "default-src 'self';");
        header('Content-Security-Policy: ' . $csp);

        if ($this->shouldRequireHttps()) {
            header('Strict-Transport-Security: max-age=63072000; includeSubDomains; preload');
        }
    }

    public function runRequestGuards(): void
    {
        $this->enforcePayloadLimit();

        if (in_array($this->context, ['admin', 'setup'], true)) {
            $this->ensureSession();
            $this->guardSessionFingerprint();
        }

        if ($this->context === 'admin') {
            $this->enforceHttpsRequirement();
            $this->checkAdminOrigin();
        }
    }

    public function ensureSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $sessionName = (string) ($this->config['admin']['session_name'] ?? 'mediamtx_admin');
        $lifetime = (int) ($this->config['admin']['cookie_lifetime'] ?? 7200);
        $requireHttps = $this->shouldRequireHttps();

        session_set_cookie_params([
            'lifetime' => $lifetime,
            'path' => '/',
            'domain' => '',
            'secure' => $requireHttps,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_name($sessionName);
        session_start();
    }

    public function getCsrfToken(): string
    {
        $this->ensureSession();
        $key = (string) ($this->config['admin']['csrf_token_name'] ?? 'csrf_token');
        if (!isset($_SESSION[$key]) || !is_string($_SESSION[$key])) {
            $_SESSION[$key] = bin2hex(random_bytes(32));
        }
        return $_SESSION[$key];
    }

    public function validateCsrfToken(?string $token): bool
    {
        if ($token === null) {
            return false;
        }
        $this->ensureSession();
        $key = (string) ($this->config['admin']['csrf_token_name'] ?? 'csrf_token');
        $sessionToken = $_SESSION[$key] ?? null;
        if (!is_string($sessionToken)) {
            return false;
        }
        return hash_equals($sessionToken, $token);
    }

    public function assertCsrfToken(?string $token): void
    {
        if (!$this->validateCsrfToken($token)) {
            $this->logger->warn('CSRF トークン検証に失敗しました。');
            throw new RuntimeException('CSRF token invalid');
        }
    }

    public function enforceRequestMethod(string ...$methods): void
    {
        $allowed = array_map('strtoupper', $methods);
        $actual = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
        if (!in_array($actual, $allowed, true)) {
            http_response_code(405);
            header('Allow: ' . implode(', ', $allowed));
            exit;
        }
    }

    private function enforcePayloadLimit(): void
    {
        $limit = (int) ($this->config['security']['max_payload_bytes'] ?? 102400);
        $length = isset($_SERVER['CONTENT_LENGTH']) ? (int) $_SERVER['CONTENT_LENGTH'] : null;
        if ($length !== null && $length > $limit) {
            $this->logger->warn('Content-Length が上限を超えています。', ['length' => $length, 'limit' => $limit]);
            http_response_code(413);
            exit('Payload too large');
        }
    }

    private function ensureSessionFingerprint(): void
    {
        if (!isset($_SESSION['_fingerprint'])) {
            $_SESSION['_fingerprint'] = $this->fingerprint();
            return;
        }
        if (!is_string($_SESSION['_fingerprint']) || $_SESSION['_fingerprint'] !== $this->fingerprint()) {
            $this->logger->warn('セッションフィンガープリントが一致しません。');
            $this->resetSession();
            throw new RuntimeException('セッション保護に失敗しました。');
        }
    }

    private function guardSessionFingerprint(): void
    {
        $this->ensureSessionFingerprint();
        if (!isset($_SESSION['_last_regen'])) {
            $_SESSION['_last_regen'] = time();
        }
        if (time() - (int) $_SESSION['_last_regen'] > 300) {
            session_regenerate_id(true);
            $_SESSION['_last_regen'] = time();
        }
    }

    private function fingerprint(): string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
        return hash('sha256', $ip . '|' . $ua);
    }

    private function resetSession(): void
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    private function enforceHttpsRequirement(): void
    {
        if (!$this->shouldRequireHttps()) {
            return;
        }
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['SERVER_PORT'] ?? '') === '443')
            || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');
        if (!$isHttps) {
            $this->logger->warn('HTTPS が必須ですが HTTP でアクセスされました。');
            http_response_code(403);
            exit('HTTPS required');
        }
    }

    private function checkAdminOrigin(): void
    {
        $allowed = $this->config['security']['allowed_admin_origins'] ?? [];
        if ($allowed === [] || !is_array($allowed)) {
            return;
        }
        $origin = $_SERVER['HTTP_ORIGIN'] ?? null;
        if ($origin === null) {
            return;
        }
        if (!in_array($origin, $allowed, true)) {
            $this->logger->warn('許可されていないオリジンからのアクセス', ['origin' => $origin]);
            http_response_code(403);
            exit('Origin not allowed');
        }
    }

    private function shouldRequireHttps(): bool
    {
        return (bool) ($this->config['admin']['require_https'] ?? false);
    }
}
