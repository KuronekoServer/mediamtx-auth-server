<?php
declare(strict_types=1);

namespace MediamtxAuth\Repositories;

use PDO;

final class MediamtxAllowedIpRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * @return array<int,string>
     */
    public function listByUser(int $userId): array
    {
        $stmt = $this->pdo->prepare('SELECT ip_address FROM mediamtx_user_ips WHERE user_id = :user_id ORDER BY ip_address ASC');
        $stmt->execute(['user_id' => $userId]);
        return array_map(static fn(array $row) => (string) $row['ip_address'], $stmt->fetchAll() ?: []);
    }

    public function allowsForUser(int $userId, string $ip): bool
    {
        $stmtMatch = $this->pdo->prepare('SELECT 1 FROM mediamtx_user_ips WHERE user_id = :user_id AND ip_address = :ip LIMIT 1');
        $stmtMatch->execute(['user_id' => $userId, 'ip' => $ip]);
        if ($stmtMatch->fetch() !== false) {
            return true;
        }

        $stmtAny = $this->pdo->prepare('SELECT 1 FROM mediamtx_user_ips WHERE user_id = :user_id LIMIT 1');
        $stmtAny->execute(['user_id' => $userId]);
        return $stmtAny->fetch() === false;
    }

    public function replace(int $userId, array $ips): void
    {
        $this->pdo->beginTransaction();

        try {
            $stmtDelete = $this->pdo->prepare('DELETE FROM mediamtx_user_ips WHERE user_id = :user_id');
            $stmtDelete->execute(['user_id' => $userId]);

            if ($ips !== []) {
                $stmtInsert = $this->pdo->prepare('INSERT INTO mediamtx_user_ips (user_id, ip_address) VALUES (:user_id, :ip_address)');
                foreach ($ips as $ip) {
                    $stmtInsert->execute([
                        'user_id' => $userId,
                        'ip_address' => $ip,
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
