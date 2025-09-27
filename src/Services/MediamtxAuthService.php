<?php
declare(strict_types=1);

namespace MediamtxAuth\Services;

use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Support\Logger;

final class MediamtxAuthService
{
    private MediamtxUserRepository $users;
    private MediamtxAllowedIpRepository $ips;
    private MediamtxPermissionRepository $permissions;
    private Logger $logger;

    public function __construct(
        MediamtxUserRepository $users,
        MediamtxAllowedIpRepository $ips,
        MediamtxPermissionRepository $permissions,
        Logger $logger
    ) {
        $this->users = $users;
        $this->ips = $ips;
        $this->permissions = $permissions;
        $this->logger = $logger;
    }

    /**
     * @param array<string,mixed> $payload
     * @return array{ok:bool,status:int,message:string}
     */
    public function authenticate(array $payload): array
    {
        $action = strtolower(trim((string) ($payload['action'] ?? '')));
        if ($action === '') {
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
            return $this->fail(401, 'unauthorized');
        }

        $authOk = $this->verifyPassword($userRow, $username, $password);
        if (!$authOk) {
            return $this->fail(401, 'unauthorized');
        }

        if (!$this->isIpAllowed($userRow, $ip)) {
            $this->logger->warn('MediaMTX 認証: IP 拒否', ['username' => $userRow['username'] ?? '', 'ip' => $ip]);
            return $this->fail(403, 'ip not allowed');
        }

        if (!$this->isPermissionAllowed($userRow, $action, $path)) {
            $this->logger->warn('MediaMTX 認証: 権限拒否', ['username' => $userRow['username'] ?? '', 'action' => $action, 'path' => $path]);
            return $this->fail(403, 'permission denied');
        }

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

    /**
     * @return array{ok:bool,status:int,message:string}
     */
    private function fail(int $status, string $message): array
    {
        return ['ok' => false, 'status' => $status, 'message' => $message];
    }
}
