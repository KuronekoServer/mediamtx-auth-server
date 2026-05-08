<?php
declare(strict_types=1);

namespace MediamtxAuth\Services;

use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxPublishDeniedIpRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Support\Logger;
use MediamtxAuth\Support\RedisAuthCache;

final class AdminDashboardService
{
    private const ALLOWED_ACTIONS = ['publish', 'read', 'playback', 'api', 'metrics', 'pprof'];

    private MediamtxUserRepository $users;
    private MediamtxAllowedIpRepository $ips;
    private MediamtxPermissionRepository $permissions;
    private MediamtxPublishDeniedIpRepository $publishDeniedIps;
    private Logger $logger;
    private ?RedisAuthCache $authCache;

    public function __construct(
        MediamtxUserRepository $users,
        MediamtxAllowedIpRepository $ips,
        MediamtxPermissionRepository $permissions,
        MediamtxPublishDeniedIpRepository $publishDeniedIps,
        Logger $logger,
        ?RedisAuthCache $authCache = null
    ) {
        $this->users = $users;
        $this->ips = $ips;
        $this->permissions = $permissions;
        $this->publishDeniedIps = $publishDeniedIps;
        $this->logger = $logger;
        $this->authCache = $authCache;
    }

    /**
     * @param array<string,mixed> $input
     * @return array{ok:bool,messages:array<int,string>,userId:?int}
     */
    public function createUser(array $input): array
    {
        $validation = $this->validateInput($input, true);
        if ($validation['messages'] !== []) {
            return ['ok' => false, 'messages' => $validation['messages'], 'userId' => null];
        }

        $userId = $this->users->create(
            $validation['username'],
            $validation['passwordHash'] ?? '',
            $validation['allowAnonymous'],
            $validation['isActive']
        );

        $this->ips->replace($userId, $validation['ips']);
        $this->permissions->replace($userId, $validation['permissions']);
        $this->publishDeniedIps->replace($userId, $validation['publishDeniedIps']);
        $this->authCache?->invalidate();

        $this->logger->info('MediaMTX ユーザーを作成しました', ['username' => $validation['username']]);
        return ['ok' => true, 'messages' => ['ユーザーを作成しました。'], 'userId' => $userId];
    }

    /**
     * @param array<string,mixed> $input
     * @return array{ok:bool,messages:array<int,string>,userId:int}
     */
    public function updateUser(int $userId, array $input): array
    {
        $validation = $this->validateInput($input, false);
        if ($validation['messages'] !== []) {
            return ['ok' => false, 'messages' => $validation['messages'], 'userId' => $userId];
        }

        $this->users->update(
            $userId,
            $validation['username'],
            $validation['passwordHash'],
            $validation['allowAnonymous'],
            $validation['isActive']
        );

        $this->ips->replace($userId, $validation['ips']);
        $this->permissions->replace($userId, $validation['permissions']);
        $this->publishDeniedIps->replace($userId, $validation['publishDeniedIps']);
        $this->authCache?->invalidate();

        $this->logger->info('MediaMTX ユーザーを更新しました', ['username' => $validation['username'], 'id' => $userId]);
        return ['ok' => true, 'messages' => ['ユーザーを更新しました。'], 'userId' => $userId];
    }

    /**
     * @return array{ok:bool,messages:array<int,string>,userId:int}
     */
    public function deleteUser(int $userId, string $username): array
    {
        $this->users->delete($userId);
        $this->authCache?->invalidate();
        $this->logger->info('MediaMTX ユーザーを削除しました', ['username' => $username, 'id' => $userId]);
        return ['ok' => true, 'messages' => ['ユーザーを削除しました。'], 'userId' => $userId];
    }

    /**
     * @param array<string,mixed> $input
     * @return array{
     *     username:string,
     *     passwordHash:?string,
     *     allowAnonymous:bool,
     *     isActive:bool,
     *     ips:array<int,string>,
    *     publishDeniedIps:array<int,string>,
     *     permissions:array<int,array{action:string,path:string,is_regex:bool}>,
     *     messages:array<int,string>
     * }
     */
    private function validateInput(array $input, bool $isCreate): array
    {
        $messages = [];

        $rawUsername = trim((string) ($input['username'] ?? ''));
        if ($rawUsername === '') {
            $messages[] = 'ユーザー名を入力してください。';
        } elseif (!preg_match('/^[A-Za-z0-9_.:@-]{1,128}$/', $rawUsername)) {
            $messages[] = 'ユーザー名は英数字と記号 (._:@-) のみ使用できます (最大128文字)。';
        }

        $password = (string) ($input['password'] ?? '');
        $passwordConfirm = (string) ($input['password_confirm'] ?? $password);

        $allowAnonymous = isset($input['allow_anonymous']) && $input['allow_anonymous'] === '1';
        $isActive = isset($input['is_active']) && $input['is_active'] === '1';

        $passwordHash = null;
        if ($isCreate || $password !== '') {
            if ($password !== $passwordConfirm) {
                $messages[] = 'パスワードが一致しません。';
            } elseif (!$allowAnonymous && strlen($password) < 8) {
                $messages[] = 'パスワードは8文字以上にしてください。';
            } elseif ($allowAnonymous && $password === '') {
                $passwordHash = '';
            } else {
                $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            }
        }

        $ips = $this->parseIps($input['allowed_ips'] ?? '');
        if ($ips['messages'] !== []) {
            $messages = array_merge($messages, $ips['messages']);
        }

        $publishDeniedIps = $this->parseIps($input['publish_denied_ips'] ?? '');
        if ($publishDeniedIps['messages'] !== []) {
            $messages = array_merge($messages, $publishDeniedIps['messages']);
        }

        $permissions = $this->parsePermissions($input['permissions_raw'] ?? '');
        if ($permissions['messages'] !== []) {
            $messages = array_merge($messages, $permissions['messages']);
        }

        if ($isCreate && !$allowAnonymous && $passwordHash === null) {
            $messages[] = 'パスワードを設定してください。';
        }

        return [
            'username' => $rawUsername,
            'passwordHash' => $passwordHash,
            'allowAnonymous' => $allowAnonymous,
            'isActive' => $isActive,
            'ips' => $ips['ips'],
            'publishDeniedIps' => $publishDeniedIps['ips'],
            'permissions' => $permissions['permissions'],
            'messages' => $messages,
        ];
    }

    /**
     * @return array{ips:array<int,string>,messages:array<int,string>}
     */
    private function parseIps(string $raw): array
    {
        $messages = [];
        $ips = [];

        $lines = preg_split('/\r?\n/', trim($raw));
        if ($lines === false) {
            $lines = [];
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $validated = filter_var($line, FILTER_VALIDATE_IP);
            if ($validated === false) {
                $messages[] = sprintf('IPアドレス "%s" が無効です。', $line);
                continue;
            }
            $ips[] = $validated;
        }

        return ['ips' => array_values(array_unique($ips)), 'messages' => $messages];
    }

    /**
     * @return array{permissions:array<int,array{action:string,path:string,is_regex:bool}>,messages:array<int,string>}
     */
    private function parsePermissions(string $raw): array
    {
        $messages = [];
        $permissions = [];

        $lines = preg_split('/\r?\n/', trim($raw));
        if ($lines === false || $lines === []) {
            return ['permissions' => [], 'messages' => ['少なくとも1件の権限を設定してください。']];
        }

        foreach ($lines as $index => $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            [$action, $path] = array_map('trim', array_pad(explode(',', $line, 2), 2, ''));
            if ($action === '' || !in_array($action, self::ALLOWED_ACTIONS, true)) {
                $messages[] = sprintf('%d行目: action が無効です。', $index + 1);
                continue;
            }
            $path = $this->truncate($path, 255);
            if ($path === '') {
                $permissions[] = [
                    'action' => $action,
                    'path' => '',
                    'is_regex' => false,
                ];
                continue;
            }
            $isRegex = false;
            if ($path[0] === '~') {
                $isRegex = true;
                $path = substr($path, 1);
                if ($path === '') {
                    $messages[] = sprintf('%d行目: 正規表現が空です。', $index + 1);
                    continue;
                }
            }
            $permissions[] = [
                'action' => $action,
                'path' => $this->truncate($path, 255),
                'is_regex' => $isRegex,
            ];
        }

        if ($permissions === []) {
            $messages[] = '少なくとも1件の権限を設定してください。';
        }

        return ['permissions' => $permissions, 'messages' => $messages];
    }

    private function truncate(string $value, int $length): string
    {
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $length);
        }
        return substr($value, 0, $length);
    }
}
