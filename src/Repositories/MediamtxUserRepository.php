<?php
declare(strict_types=1);

namespace MediamtxAuth\Repositories;

use PDO;

final class MediamtxUserRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function all(): array
    {
        $stmt = $this->pdo->query('SELECT * FROM mediamtx_users ORDER BY username ASC');
        return $stmt->fetchAll() ?: [];
    }

    /**
     * @return array<string,mixed>|null
     */
    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM mediamtx_users WHERE id = :id LIMIT 1');
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function findByUsername(string $username): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM mediamtx_users WHERE username = :username LIMIT 1');
        $stmt->execute(['username' => $username]);
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function findAnonymousActive(): array
    {
        $stmt = $this->pdo->query('SELECT * FROM mediamtx_users WHERE allow_anonymous = 1 AND is_active = 1');
        return $stmt->fetchAll() ?: [];
    }

    /**
     * @return array<string,mixed>|null
     */
    public function findFirstAnonymousActive(): ?array
    {
        $stmt = $this->pdo->query('SELECT * FROM mediamtx_users WHERE allow_anonymous = 1 AND is_active = 1 ORDER BY id ASC LIMIT 1');
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    public function create(string $username, string $passwordHash, bool $allowAnonymous, bool $isActive): int
    {
        $stmt = $this->pdo->prepare('INSERT INTO mediamtx_users (username, password_hash, allow_anonymous, is_active) VALUES (:username, :password_hash, :allow_anonymous, :is_active)');
        $stmt->execute([
            'username' => $username,
            'password_hash' => $passwordHash,
            'allow_anonymous' => $allowAnonymous ? 1 : 0,
            'is_active' => $isActive ? 1 : 0,
        ]);
        return (int) $this->pdo->lastInsertId();
    }

    public function update(int $id, string $username, ?string $passwordHash, bool $allowAnonymous, bool $isActive): void
    {
        if ($passwordHash !== null) {
            $stmt = $this->pdo->prepare('UPDATE mediamtx_users SET username = :username, password_hash = :password_hash, allow_anonymous = :allow_anonymous, is_active = :is_active, updated_at = CURRENT_TIMESTAMP WHERE id = :id');
            $stmt->execute([
                'username' => $username,
                'password_hash' => $passwordHash,
                'allow_anonymous' => $allowAnonymous ? 1 : 0,
                'is_active' => $isActive ? 1 : 0,
                'id' => $id,
            ]);
        } else {
            $stmt = $this->pdo->prepare('UPDATE mediamtx_users SET username = :username, allow_anonymous = :allow_anonymous, is_active = :is_active, updated_at = CURRENT_TIMESTAMP WHERE id = :id');
            $stmt->execute([
                'username' => $username,
                'allow_anonymous' => $allowAnonymous ? 1 : 0,
                'is_active' => $isActive ? 1 : 0,
                'id' => $id,
            ]);
        }
    }

    public function delete(int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM mediamtx_users WHERE id = :id');
        $stmt->execute(['id' => $id]);
    }
}
