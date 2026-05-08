<?php
declare(strict_types=1);

namespace MediamtxAuth\Repositories;

use Generator;
use PDO;

final class MediamtxPermissionRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * @return array<int,array{action:string,path:string,is_regex:bool}>
     */
    public function listByUser(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT action, path, is_regex FROM mediamtx_permissions WHERE user_id = :user_id ORDER BY id ASC');
        $stmt->execute(['user_id' => $userId]);
        $rows = $stmt->fetchAll() ?: [];
        return array_map(static function (array $row): array {
            return [
                'action' => (string) $row['action'],
                'path' => (string) $row['path'],
                'is_regex' => ((int) $row['is_regex']) === 1,
            ];
        }, $rows);
    }

    public function hasDirectPermissionForUserAndAction(int $userId, string $action, string $path): bool
    {
        $stmt = $this->pdo->prepare(
            'SELECT 1 FROM mediamtx_permissions '
            . 'WHERE user_id = :user_id AND action = :action '
            . 'AND path IN ("", :path) AND (path = "" OR is_regex = 0) '
            . 'LIMIT 1'
        );
        $stmt->execute(['user_id' => $userId, 'action' => $action, 'path' => $path]);
        return $stmt->fetch() !== false;
    }

    /**
     * @return Generator<int,array{path:string}>
     */
    public function iterateRegexByUserAndAction(int $userId, string $action): Generator
    {
        $stmt = $this->pdo->prepare('SELECT path FROM mediamtx_permissions WHERE user_id = :user_id AND action = :action AND is_regex = 1 AND path <> ""');
        $stmt->execute(['user_id' => $userId, 'action' => $action]);

        try {
            while (($row = $stmt->fetch()) !== false) {
                yield ['path' => (string) $row['path']];
            }
        } finally {
            $stmt->closeCursor();
        }
    }

    public function hasNonAnonymousExactPathByAction(string $action, string $path): bool
    {
        $stmt = $this->pdo->prepare(
            'SELECT 1 FROM mediamtx_permissions p '
            . 'INNER JOIN mediamtx_users u ON u.id = p.user_id '
            . 'WHERE u.allow_anonymous = 0 AND p.action = :action AND p.is_regex = 0 AND p.path <> "" AND p.path = :path '
            . 'LIMIT 1'
        );
        $stmt->execute(['action' => $action, 'path' => $path]);
        return $stmt->fetch() !== false;
    }

    /**
     * @return Generator<int,array{path:string}>
     */
    public function iterateNonAnonymousRegexPathsByAction(string $action): Generator
    {
        $stmt = $this->pdo->prepare(
            'SELECT p.path FROM mediamtx_permissions p '
            . 'INNER JOIN mediamtx_users u ON u.id = p.user_id '
            . 'WHERE u.allow_anonymous = 0 AND p.action = :action AND p.is_regex = 1 AND p.path <> ""'
        );
        $stmt->execute(['action' => $action]);

        try {
            while (($row = $stmt->fetch()) !== false) {
                yield ['path' => (string) $row['path']];
            }
        } finally {
            $stmt->closeCursor();
        }
    }

    /**
     * @return array<int,array{user_id:int,action:string,path:string,is_regex:bool}>
     */
    public function listAll(): array
    {
        $stmt = $this->pdo->query('SELECT user_id, action, path, is_regex FROM mediamtx_permissions ORDER BY user_id ASC, id ASC');
        $rows = $stmt->fetchAll() ?: [];
        return array_map(static function (array $row): array {
            return [
                'user_id' => (int) $row['user_id'],
                'action' => (string) $row['action'],
                'path' => (string) $row['path'],
                'is_regex' => ((int) $row['is_regex']) === 1,
            ];
        }, $rows);
    }

    /**
     * @param array<int,array{action:string,path:string,is_regex:bool}> $permissions
     */
    public function replace(int $userId, array $permissions): void
    {
        $this->pdo->beginTransaction();

        try {
            $stmtDelete = $this->pdo->prepare('DELETE FROM mediamtx_permissions WHERE user_id = :user_id');
            $stmtDelete->execute(['user_id' => $userId]);

            if ($permissions !== []) {
                $stmtInsert = $this->pdo->prepare('INSERT INTO mediamtx_permissions (user_id, action, path, is_regex) VALUES (:user_id, :action, :path, :is_regex)');
                foreach ($permissions as $permission) {
                    $stmtInsert->execute([
                        'user_id' => $userId,
                        'action' => $permission['action'],
                        'path' => $permission['path'],
                        'is_regex' => $permission['is_regex'] ? 1 : 0,
                    ]);
                }
            }

            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }
}
