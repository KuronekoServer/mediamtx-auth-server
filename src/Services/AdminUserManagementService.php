<?php
declare(strict_types=1);

namespace MediamtxAuth\Services;

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Security\Security;
use MediamtxAuth\Security\Totp;
use MediamtxAuth\Support\Logger;

final class AdminUserManagementService
{
    private const USERNAME_PATTERN = '/^[A-Za-z0-9_.:@-]{3,128}$/';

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

    /**
     * @return array<int,array<string,mixed>>
     */
    public function listAdmins(): array
    {
        return $this->admins->all();
    }

    /**
     * @return array{ok:bool,messages:array<int,string>}
     */
    public function createAdmin(array $input): array
    {
        $messages = [];
        $username = trim((string) ($input['username'] ?? ''));
        $password = (string) ($input['password'] ?? '');
        $confirm = (string) ($input['password_confirm'] ?? '');

        if ($username === '' || !preg_match(self::USERNAME_PATTERN, $username)) {
            $messages[] = 'ユーザー名は英数字と記号 (._:@-) を使用し3文字以上128文字以下で入力してください。';
        }

        if ($password === '' || $confirm === '') {
            $messages[] = 'パスワードと確認用パスワードを入力してください。';
        } elseif ($password !== $confirm) {
            $messages[] = 'パスワードが一致しません。';
        } elseif (strlen($password) < 12) {
            $messages[] = 'パスワードは12文字以上にしてください。';
        }

        if ($messages !== []) {
            return ['ok' => false, 'messages' => $messages];
        }

        try {
            $id = $this->admins->create($username, password_hash($password, PASSWORD_DEFAULT));
            $this->logger->info('管理者を作成しました', ['id' => $id, 'username' => $username]);
            return ['ok' => true, 'messages' => ['管理者ユーザーを作成しました。']];
        } catch (\Throwable $e) {
            $this->logger->error('管理者作成に失敗しました', ['error' => $e->getMessage()]);
            $messages[] = '管理者作成に失敗しました。既に同じユーザー名が存在していないか確認してください。';
            return ['ok' => false, 'messages' => $messages];
        }
    }

    /**
     * @return array{ok:bool,messages:array<int,string>}
     */
    public function resetPassword(int $adminId, array $input): array
    {
        $user = $this->admins->findById($adminId);
        if ($user === null) {
            return ['ok' => false, 'messages' => ['対象の管理者が見つかりません。']];
        }

        $password = (string) ($input['new_password'] ?? '');
        $confirm = (string) ($input['new_password_confirm'] ?? '');

        $messages = [];
        if ($password === '' || $confirm === '') {
            $messages[] = '新しいパスワードと確認を入力してください。';
        } elseif ($password !== $confirm) {
            $messages[] = 'パスワードが一致しません。';
        } elseif (strlen($password) < 12) {
            $messages[] = 'パスワードは12文字以上にしてください。';
        }

        if ($messages !== []) {
            return ['ok' => false, 'messages' => $messages];
        }

        $this->admins->updatePassword($adminId, password_hash($password, PASSWORD_DEFAULT));
        $this->logger->info('管理者パスワードを更新しました', ['id' => $adminId, 'username' => $user['username'] ?? 'unknown']);
        return ['ok' => true, 'messages' => ['パスワードを更新しました。']];
    }

    public function disableOtp(int $adminId): array
    {
        $user = $this->admins->findById($adminId);
        if ($user === null) {
            return ['ok' => false, 'messages' => ['対象の管理者が見つかりません。']];
        }
        $this->admins->setOtp($adminId, null, false);
        $this->logger->info('管理者のOTPを無効化しました', ['id' => $adminId, 'username' => $user['username'] ?? 'unknown']);
        return ['ok' => true, 'messages' => ['ワンタイムパスワードを無効化しました。']];
    }

    public function verifyAndEnableOtp(int $adminId, string $secret, string $code): array
    {
        $user = $this->admins->findById($adminId);
        if ($user === null) {
            return ['ok' => false, 'messages' => ['対象の管理者が見つかりません。']];
        }
        try {
            if (!$this->totp->verifyCode($secret, $code)) {
                return ['ok' => false, 'messages' => ['ワンタイムパスコードが正しくありません。']];
            }
        } catch (\Throwable $e) {
            $this->logger->error('OTP検証に失敗しました', ['error' => $e->getMessage()]);
            return ['ok' => false, 'messages' => ['OTP 検証に失敗しました。']];
        }

        $this->admins->setOtp($adminId, $secret, true);
        $this->logger->info('管理者のOTPを有効化しました', ['id' => $adminId, 'username' => $user['username'] ?? 'unknown']);
        return ['ok' => true, 'messages' => ['ワンタイムパスワードを有効化しました。']];
    }

    public function getTotp(): Totp
    {
        return $this->totp;
    }
}
