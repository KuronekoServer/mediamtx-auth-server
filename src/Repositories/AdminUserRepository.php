<?php
declare(strict_types=1);

namespace MediamtxAuth\Repositories;

use PDO;

final class AdminUserRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function findByUsername(string $username): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM admin_users WHERE username = :username AND is_active = 1 LIMIT 1');
        $stmt->execute(['username' => $username]);
        $user = $stmt->fetch();
        return $user !== false ? $user : null;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM admin_users WHERE id = :id LIMIT 1');
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function all(): array
    {
        $stmt = $this->pdo->query('SELECT id, username, is_active, otp_enabled, created_at, updated_at FROM admin_users ORDER BY username ASC');
        return $stmt->fetchAll() ?: [];
    }

    public function create(string $username, string $passwordHash): int
    {
        $stmt = $this->pdo->prepare('INSERT INTO admin_users (username, password_hash, is_active, otp_secret, otp_enabled) VALUES (:username, :password_hash, 1, NULL, 0)');
        $stmt->execute([
            'username' => $username,
            'password_hash' => $passwordHash,
        ]);
        return (int) $this->pdo->lastInsertId();
    }

    public function countActive(): int
    {
        $stmt = $this->pdo->query('SELECT COUNT(*) AS cnt FROM admin_users WHERE is_active = 1');
        $row = $stmt->fetch();
        return (int) ($row['cnt'] ?? 0);
    }

    public function updatePassword(int $id, string $passwordHash): void
    {
        $stmt = $this->pdo->prepare('UPDATE admin_users SET password_hash = :password_hash, updated_at = CURRENT_TIMESTAMP WHERE id = :id');
        $stmt->execute([
            'password_hash' => $passwordHash,
            'id' => $id,
        ]);
    }

    public function setOtp(int $id, ?string $secret, bool $enabled): void
    {
        $stmt = $this->pdo->prepare('UPDATE admin_users SET otp_secret = :otp_secret, otp_enabled = :otp_enabled, updated_at = CURRENT_TIMESTAMP WHERE id = :id');
        $stmt->execute([
            'otp_secret' => $secret,
            'otp_enabled' => $enabled ? 1 : 0,
            'id' => $id,
        ]);
    }
}
