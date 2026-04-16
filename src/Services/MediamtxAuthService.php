<?php
declare(strict_types=1);

namespace MediamtxAuth\Services;

use MediamtxAuth\Repositories\AuthLogRepository;
use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxPublishDeniedIpRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Support\Logger;

final class MediamtxAuthService
{
    private MediamtxUserRepository $users;
    private MediamtxAllowedIpRepository $ips;
    private MediamtxPermissionRepository $permissions;
    private MediamtxPublishDeniedIpRepository $publishDeniedIps;
    private AuthLogRepository $authLogs;
    private Logger $logger;

    public function __construct(
        MediamtxUserRepository $users,
        MediamtxAllowedIpRepository $ips,
        MediamtxPermissionRepository $permissions,
        MediamtxPublishDeniedIpRepository $publishDeniedIps,
        AuthLogRepository $authLogs,
        Logger $logger
    ) {
        $this->users = $users;
        $this->ips = $ips;
        $this->permissions = $permissions;
        $this->publishDeniedIps = $publishDeniedIps;
        $this->authLogs = $authLogs;
        $this->logger = $logger;
    }

    /**
     * @param array<string,mixed> $payload
     * @return array{ok:bool,status:int,message:string}
     */
    public function authenticate(array $payload, ?string $gatewayIp = null): array
    {
        $action = strtolower(trim((string) ($payload['action'] ?? '')));
        if ($action === '') {
            $usernameRaw = trim((string) ($payload['user'] ?? ''));
            $password = (string) ($payload['password'] ?? '');
            $ipRaw = (string) ($payload['ip'] ?? '');
            $path = $this->normalizePath((string) ($payload['path'] ?? ''));
            $ip = filter_var($ipRaw, FILTER_VALIDATE_IP) ?: $ipRaw;
            $this->recordAttempt(
                $usernameRaw,
                null,
                $action,
                $path,
                $ip,
                false,
                400,
                'missing_action',
                $gatewayIp,
                ['password_supplied' => $password !== '' ? 'yes' : 'no']
            );
            $this->logger->warn('MediaMTX 認証: action が空です', ['payload' => $this->redact($payload)]);
            return $this->fail(400, 'missing action');
        }

        $username = trim((string) ($payload['user'] ?? ''));
        $password = (string) ($payload['password'] ?? '');
        $ipRaw = (string) ($payload['ip'] ?? '');
        $path = $this->normalizePath((string) ($payload['path'] ?? ''));

        $ip = filter_var($ipRaw, FILTER_VALIDATE_IP) ?: $ipRaw;

        $userRow = $this->users->findByUsername($username);
        if (!$this->isUsableUser($userRow)) {
            $userRow = null;
        }

        if ($userRow === null && ($username === '' || strtolower($username) === 'any')) {
            $candidates = $this->users->findAnonymousActive();
            foreach ($candidates as $candidate) {
                if ($this->isUsableUser($candidate)) {
                    $userRow = $candidate;
                    break;
                }
            }
        }

        if ($userRow === null) {
            $this->logger->warn('MediaMTX 認証: ユーザーが見つかりません', ['username' => $username]);
            $this->recordAttempt($username, null, $action, $path, $ip, false, 401, 'user_not_found', $gatewayIp);
            return $this->fail(401, 'unauthorized');
        }

        $authOk = $this->verifyPassword($userRow, $username, $password);
        if (!$authOk) {
            $this->recordAttempt($username, $userRow, $action, $path, $ip, false, 401, 'invalid_password', $gatewayIp);
            return $this->fail(401, 'unauthorized');
        }

        if (!$this->isIpAllowed($userRow, $ip)) {
            $this->logger->warn('MediaMTX 認証: IP 拒否', ['username' => $userRow['username'] ?? '', 'ip' => $ip]);
            $this->recordAttempt($username, $userRow, $action, $path, $ip, false, 403, 'ip_not_allowed', $gatewayIp);
            return $this->fail(403, 'ip not allowed');
        }

        if ($this->isPublishDenied($userRow, $action, $ip)) {
            $this->logger->warn('MediaMTX 認証: publish 拒否 IP', ['username' => $userRow['username'] ?? '', 'ip' => $ip]);
            $this->recordAttempt($username, $userRow, $action, $path, $ip, false, 403, 'publish_ip_denied', $gatewayIp);
            return $this->fail(403, 'publish denied from this ip');
        }

        // 専用ユーザーのストリームキー保護チェック
        if (!$this->isPathAvailableForUser($userRow, $action, $path)) {
            $this->logger->warn('MediaMTX 認証: 専用ストリームキーへのアクセス拒否', [
                'username' => $userRow['username'] ?? '',
                'action' => $action,
                'path' => $path
            ]);
            $this->recordAttempt($username, $userRow, $action, $path, $ip, false, 403, 'exclusive_path_denied', $gatewayIp);
            return $this->fail(403, 'permission denied');
        }

        if (!$this->isPermissionAllowed($userRow, $action, $path)) {
            $this->logger->warn('MediaMTX 認証: 権限拒否', ['username' => $userRow['username'] ?? '', 'action' => $action, 'path' => $path]);
            $this->recordAttempt($username, $userRow, $action, $path, $ip, false, 403, 'permission_denied', $gatewayIp);
            return $this->fail(403, 'permission denied');
        }

        $this->recordAttempt($username, $userRow, $action, $path, $ip, true, 200, 'success', $gatewayIp);
        $this->logger->info('MediaMTX 認証: 成功', [
            'username' => $userRow['username'] ?? '',
            'action' => $action,
            'path' => $path,
            'ip' => $ip,
        ]);
        return ['ok' => true, 'status' => 200, 'message' => 'ok'];
    }

    /**
     * @param array<string,mixed>|null $user
     */
    private function isUsableUser(?array $user): bool
    {
        if ($user === null) {
            return false;
        }
        if (((int) ($user['is_active'] ?? 0)) !== 1) {
            return false;
        }
        return true;
    }

    /**
     * @param array<string,mixed> $user
     */
    private function verifyPassword(array $user, string $requestedUsername, string $password): bool
    {
        $allowAnonymous = ((int) ($user['allow_anonymous'] ?? 0)) === 1;
        $storedHash = (string) ($user['password_hash'] ?? '');

        if ($allowAnonymous && ($requestedUsername === '' || strtolower($requestedUsername) === 'any')) {
            return true;
        }

        if ($storedHash === '') {
            // password-less user, only allow if password also空
            return $password === '';
        }

        if (!password_verify($password, $storedHash)) {
            $this->logger->warn('MediaMTX 認証: パスワード不一致', ['username' => $user['username'] ?? '']);
            return false;
        }

        return true;
    }

    /**
     * @param array<string,mixed> $user
     */
    private function isIpAllowed(array $user, string $ip): bool
    {
        $ips = $this->ips->listByUser((int) $user['id']);
        if ($ips === []) {
            return true;
        }
        return in_array($ip, $ips, true);
    }

    /**
     * @param array<string,mixed> $user
     */
    private function isPublishDenied(array $user, string $action, string $ip): bool
    {
        if ($action !== 'publish') {
            return false;
        }

        $ips = $this->publishDeniedIps->listByUser((int) $user['id']);
        if ($ips === []) {
            return false;
        }

        return in_array($ip, $ips, true);
    }

    /**
     * @param array<string,mixed> $user
     */
    private function isPathAvailableForUser(array $user, string $action, string $path): bool
    {
        $isAnonymous = ((int) ($user['allow_anonymous'] ?? 0)) === 1;
        
        // 匿名ユーザーの場合、他の専用ユーザーのストリームキーをチェック
        if ($isAnonymous) {
            // 全ての非匿名ユーザーのパーミッションを取得
            $allPermissions = $this->permissions->listAll();
            
            foreach ($allPermissions as $permission) {
                // 匿名ユーザー以外のパーミッションをチェック
                if ($permission['action'] !== $action) {
                    continue;
                }
                
                // このパーミッションを持つユーザーを取得
                $permissionUser = $this->users->findById((int) $permission['user_id']);
                if ($permissionUser === null) {
                    continue;
                }
                
                // 匿名ユーザーのパーミッションはスキップ
                if (((int) ($permissionUser['allow_anonymous'] ?? 0)) === 1) {
                    continue;
                }
                
                // 専用ユーザーが持つパスかチェック
                $permPath = $permission['path'];
                if ($permPath === '') {
                    continue; // ワイルドカードは除外
                }
                
                $matches = false;
                if ($permission['is_regex']) {
                    $pattern = $this->buildRegex($permPath);
                    if ($pattern !== null && preg_match($pattern, $path) === 1) {
                        $matches = true;
                    }
                } elseif ($permPath === $path) {
                    $matches = true;
                }
                
                // 専用ユーザーのパスにマッチした場合、匿名ユーザーはアクセス不可
                if ($matches) {
                    return false;
                }
            }
        }
        
        return true;
    }

    /**
     * @param array<string,mixed> $user
     */
    private function isPermissionAllowed(array $user, string $action, string $path): bool
    {
        $permissions = $this->permissions->listByUser((int) $user['id']);
        if ($permissions === []) {
            return false;
        }
        foreach ($permissions as $permission) {
            if ($permission['action'] !== $action) {
                continue;
            }
            $permPath = $permission['path'];
            if ($permPath === '') {
                return true;
            }
            if ($permission['is_regex']) {
                $pattern = $this->buildRegex($permPath);
                if ($pattern !== null && preg_match($pattern, $path) === 1) {
                    return true;
                }
            } elseif ($permPath === $path) {
                return true;
            }
        }
        return false;
    }

    private function buildRegex(string $pattern): ?string
    {
        if ($pattern === '') {
            return null;
        }
        $delim = '#';
        if (str_contains($pattern, $delim)) {
            $delim = '/';
        }
        $regex = $delim . $pattern . $delim . 'u';
        set_error_handler(static function () {
        });
        $result = @preg_match($regex, '');
        restore_error_handler();
        if ($result === false) {
            $this->logger->warn('MediaMTX 認証: 正規表現が無効です', ['pattern' => $pattern]);
            return null;
        }
        return $regex;
    }

    private function normalizePath(string $path): string
    {
        $trimmed = trim($path);
        if (function_exists('mb_substr')) {
            return mb_substr($trimmed, 0, 255);
        }
        return substr($trimmed, 0, 255);
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function redact(array $payload): array
    {
        if (isset($payload['password'])) {
            $payload['password'] = '***';
        }
        if (isset($payload['token'])) {
            $payload['token'] = '***';
        }
        return $payload;
    }

    private function recordAttempt(
        string $requestedUsername,
        ?array $resolvedUser,
        string $action,
        string $path,
        string $ip,
        bool $success,
        int $status,
        string $reason,
        ?string $gatewayIp,
        array $extra = []
    ): void {
        $details = $extra;
        if ($details === []) {
            $details = null;
        }

        $this->authLogs->record([
            'requested_username' => $requestedUsername,
            'resolved_username' => $resolvedUser['username'] ?? null,
            'user_id' => isset($resolvedUser['id']) ? (int) $resolvedUser['id'] : null,
            'action' => $action,
            'path' => $path,
            'ip_address' => $ip,
            'gateway_ip' => $gatewayIp,
            'status_code' => $status,
            'success' => $success,
            'reason' => $reason,
            'details' => $details,
        ]);
    }

    /**
     * @return array{ok:bool,status:int,message:string}
     */
    private function fail(int $status, string $message): array
    {
        return ['ok' => false, 'status' => $status, 'message' => $message];
    }
}
