<?php
declare(strict_types=1);

namespace MediamtxAuth\Services;

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Security\Security;
use MediamtxAuth\Security\Totp;
use MediamtxAuth\Support\Logger;
use RuntimeException;

final class AdminAuthService
{
    private AdminUserRepository $admins;
    private Security $security;
    private Logger $logger;
    private Totp $totp;

    public function __construct(AdminUserRepository $admins, Security $security, Logger $logger, ?Totp $totp = null)
    {
        $this->admins = $admins;
        $this->security = $security;
        $this->logger = $logger;
        $this->totp = $totp ?? new Totp();
    }

    public function attemptLogin(string $username, string $password, ?string $otpCode = null): bool
    {
        $this->security->ensureSession();

        $username = trim($username);
        if ($username === '' || $password === '') {
            return false;
        }

        $admin = $this->admins->findByUsername($username);
        if ($admin === null) {
            $this->logger->warn('管理者認証失敗: ユーザーが存在しません', ['username' => $username]);
            return false;
        }

        $hash = $admin['password_hash'] ?? '';
        if (!is_string($hash) || $hash === '' || !password_verify($password, $hash)) {
            $this->logger->warn('管理者認証失敗: パスワード不一致', ['username' => $username]);
            return false;
        }

        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $this->admins->updatePassword((int) $admin['id'], password_hash($password, PASSWORD_DEFAULT));
        }

        if ((int) ($admin['otp_enabled'] ?? 0) === 1) {
            $secret = $admin['otp_secret'] ?? '';
            if (!is_string($secret) || $secret === '') {
                $this->logger->error('管理者OTP設定が不正です。', ['username' => $username]);
                return false;
            }
            if ($otpCode === null || $otpCode === '') {
                $this->logger->warn('管理者認証失敗: OTP未入力', ['username' => $username]);
                return false;
            }
            try {
                if (!$this->totp->verifyCode($secret, $otpCode)) {
                    $this->logger->warn('管理者認証失敗: OTP不正', ['username' => $username]);
                    return false;
                }
            } catch (\Throwable $e) {
                $this->logger->error('OTP検証中に例外が発生', ['error' => $e->getMessage()]);
                return false;
            }
        }

        $this->security->ensureSession();
        $_SESSION['admin_id'] = (int) $admin['id'];
        $_SESSION['admin_username'] = $username;
        $_SESSION['admin_authenticated_at'] = time();
        session_regenerate_id(true);
        $this->logger->info('管理者ログイン成功', ['username' => $username]);
        return true;
    }

    public function logout(): void
    {
        $this->security->ensureSession();
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /**
     * @return array<string,mixed>
     */
    public function requireAuthenticated(): array
    {
        $this->security->ensureSession();
        $id = $_SESSION['admin_id'] ?? null;
        $username = $_SESSION['admin_username'] ?? null;
        if (!is_int($id) || !is_string($username)) {
            throw new RuntimeException('認証が必要です。');
        }
        return [
            'id' => $id,
            'username' => $username,
        ];
    }

    public function isAuthenticated(): bool
    {
        $this->security->ensureSession();
        return isset($_SESSION['admin_id'], $_SESSION['admin_username'])
            && is_int($_SESSION['admin_id'])
            && is_string($_SESSION['admin_username']);
    }
}
