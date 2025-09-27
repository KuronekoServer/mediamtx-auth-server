<?php
declare(strict_types=1);

namespace MediamtxAuth\Repositories;

use DateTimeImmutable;
use PDO;
use PDOException;
use Throwable;

final class AuthLogRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * @param array<string,mixed> $data
     */
    public function record(array $data): void
    {
       $sql = 'INSERT INTO auth_logs (requested_username, resolved_username, user_id, action, path, ip_address, gateway_ip, status_code, success, reason, details) '
           . 'VALUES (:requested_username, :resolved_username, :user_id, :action, :path, :ip_address, :gateway_ip, :status_code, :success, :reason, :details)';

        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':requested_username', $this->truncate((string) ($data['requested_username'] ?? ''), 128));
        $resolved = $data['resolved_username'] ?? null;
        if ($resolved === null || $resolved === '') {
            $stmt->bindValue(':resolved_username', null, PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':resolved_username', $this->truncate((string) $resolved, 128));
        }

        $userId = $data['user_id'] ?? null;
        if ($userId === null) {
            $stmt->bindValue(':user_id', null, PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':user_id', (int) $userId, PDO::PARAM_INT);
        }

        $stmt->bindValue(':action', $this->truncate(strtolower((string) ($data['action'] ?? '')), 32));
        $stmt->bindValue(':path', $this->truncate((string) ($data['path'] ?? ''), 255));
        $stmt->bindValue(':ip_address', $this->truncate((string) ($data['ip_address'] ?? ''), 45));
        $gatewayIp = $this->normalizeNullableIp($data['gateway_ip'] ?? null);
        if ($gatewayIp === null) {
            $stmt->bindValue(':gateway_ip', null, PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':gateway_ip', $gatewayIp);
        }
    $stmt->bindValue(':status_code', (int) ($data['status_code'] ?? 0), PDO::PARAM_INT);
        $stmt->bindValue(':success', !empty($data['success']) ? 1 : 0, PDO::PARAM_INT);
        $stmt->bindValue(':reason', $this->truncate(strtolower((string) ($data['reason'] ?? 'unknown')), 64));

        $details = $data['details'] ?? null;
        if (is_array($details)) {
            $encoded = json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR);
            $stmt->bindValue(':details', $encoded === false ? null : $encoded);
        } elseif (is_string($details)) {
            $stmt->bindValue(':details', $details === '' ? null : $details);
        } else {
            $stmt->bindValue(':details', null, PDO::PARAM_NULL);
        }

        try {
            $stmt->execute();
        } catch (PDOException $e) {
            // swallow logging failure; we do not rethrow to avoid breaking auth flow
        }
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function findRecent(
        ?string $usernameFilter,
        ?bool $successFilter,
        ?string $actionFilter,
        ?DateTimeImmutable $since,
        ?string $gatewayIpFilter,
        int $limit = 200,
        int $offset = 0
    ): array
    {
        $conditions = [];
        $params = [];

        if ($usernameFilter !== null && $usernameFilter !== '') {
            $conditions[] = '(requested_username LIKE :username OR resolved_username LIKE :username)';
            $params[':username'] = '%' . $usernameFilter . '%';
        }

        if ($successFilter !== null) {
            $conditions[] = 'success = :success';
            $params[':success'] = $successFilter ? 1 : 0;
        }

        if ($actionFilter !== null && $actionFilter !== '') {
            $conditions[] = 'action LIKE :action';
            $params[':action'] = '%' . $actionFilter . '%';
        }

        if ($since !== null) {
            $conditions[] = 'occurred_at >= :since';
            $params[':since'] = $since->format('Y-m-d H:i:s');
        }

        if ($gatewayIpFilter !== null && $gatewayIpFilter !== '') {
            $conditions[] = 'gateway_ip LIKE :gateway_ip';
            $params[':gateway_ip'] = '%' . $gatewayIpFilter . '%';
        }

        $sql = 'SELECT id, requested_username, resolved_username, user_id, action, path, ip_address, gateway_ip, status_code, success, reason, details, occurred_at '
             . 'FROM auth_logs';

        if ($conditions !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $conditions);
        }

        $sql .= ' ORDER BY occurred_at DESC LIMIT :limit OFFSET :offset';

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $key => $value) {
            if ($key === ':success') {
                $stmt->bindValue($key, (int) $value, PDO::PARAM_INT);
            } else {
                $stmt->bindValue($key, $value);
            }
        }
        $stmt->bindValue(':limit', max(1, $limit), PDO::PARAM_INT);
        $stmt->bindValue(':offset', max(0, $offset), PDO::PARAM_INT);

        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return is_array($rows) ? $rows : [];
    }

    public function countByFilters(
        ?string $usernameFilter,
        ?bool $successFilter,
        ?string $actionFilter,
        ?DateTimeImmutable $since,
        ?string $gatewayIpFilter
    ): int {
        $conditions = [];
        $params = [];

        if ($usernameFilter !== null && $usernameFilter !== '') {
            $conditions[] = '(requested_username LIKE :username OR resolved_username LIKE :username)';
            $params[':username'] = '%' . $usernameFilter . '%';
        }

        if ($successFilter !== null) {
            $conditions[] = 'success = :success';
            $params[':success'] = $successFilter ? 1 : 0;
        }

        if ($actionFilter !== null && $actionFilter !== '') {
            $conditions[] = 'action LIKE :action';
            $params[':action'] = '%' . $actionFilter . '%';
        }

        if ($since !== null) {
            $conditions[] = 'occurred_at >= :since';
            $params[':since'] = $since->format('Y-m-d H:i:s');
        }

        if ($gatewayIpFilter !== null && $gatewayIpFilter !== '') {
            $conditions[] = 'gateway_ip LIKE :gateway_ip';
            $params[':gateway_ip'] = '%' . $gatewayIpFilter . '%';
        }

        $sql = 'SELECT COUNT(*) AS cnt FROM auth_logs';
        if ($conditions !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $conditions);
        }

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $key => $value) {
            if ($key === ':success') {
                $stmt->bindValue($key, (int) $value, PDO::PARAM_INT);
            } else {
                $stmt->bindValue($key, $value);
            }
        }

        $stmt->execute();
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (is_array($row) && isset($row['cnt'])) {
            return (int) $row['cnt'];
        }
        return 0;
    }

    public function pruneOlderThan(DateTimeImmutable $threshold): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM auth_logs WHERE occurred_at < :threshold');
        $stmt->bindValue(':threshold', $threshold->format('Y-m-d H:i:s'));
        try {
            $stmt->execute();
            return $stmt->rowCount();
        } catch (Throwable $e) {
            return 0;
        }
    }

    private function truncate(string $value, int $length): string
    {
        if ($length <= 0) {
            return '';
        }
        if (function_exists('mb_strlen') && mb_strlen($value, 'UTF-8') > $length) {
            return mb_substr($value, 0, $length, 'UTF-8');
        }
        if (strlen($value) > $length) {
            return substr($value, 0, $length);
        }
        return $value;
    }

    private function normalizeNullableIp($value): ?string
    {
        $ip = $value;
        if (is_string($ip)) {
            $ip = trim($ip);
            if ($ip === '') {
                return null;
            }
            return $this->truncate($ip, 45);
        }
        return null;
    }
}
