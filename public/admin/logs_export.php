<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Repositories\AuthLogRepository;
use MediamtxAuth\Services\AdminAuthService;

$context = 'admin';
$bootstrap = require __DIR__ . '/../../bootstrap.php';
/** @var MediamtxAuth\Security\Security $security */
$security = $bootstrap['security'];
/** @var MediamtxAuth\Support\Logger $logger */
$logger = $bootstrap['logger'];
/** @var PDO $db */
$db = $bootstrap['db'];

$authService = new AdminAuthService(new AdminUserRepository($db), $security, $logger);

try {
    $authService->requireAuthenticated();
} catch (RuntimeException $e) {
    header('Location: login.php');
    exit;
}

$usernameFilter = trim((string) ($_GET['username'] ?? ''));
$resultFilter = (string) ($_GET['result'] ?? 'all');
$periodFilter = (string) ($_GET['period'] ?? '24h');
$actionFilter = trim((string) ($_GET['action'] ?? ''));
$serverIpFilter = trim((string) ($_GET['server_ip'] ?? ''));
$limit = (int) ($_GET['limit'] ?? 5000);
if ($limit <= 0) {
    $limit = 5000;
}
$limit = min($limit, 20000); // hard upper bound to avoid excessive exports

$allowedResults = ['all', 'success', 'failure'];
if (!in_array($resultFilter, $allowedResults, true)) {
    $resultFilter = 'all';
}

$allowedPeriods = ['1h', '24h', '7d', '30d', '90d', 'all'];
if (!in_array($periodFilter, $allowedPeriods, true)) {
    $periodFilter = '24h';
}

$successFilter = null;
if ($resultFilter === 'success') {
    $successFilter = true;
} elseif ($resultFilter === 'failure') {
    $successFilter = false;
}

$now = new DateTimeImmutable('now');
$since = null;
switch ($periodFilter) {
    case '1h':
        $since = $now->sub(new DateInterval('PT1H'));
        break;
    case '24h':
        $since = $now->sub(new DateInterval('P1D'));
        break;
    case '7d':
        $since = $now->sub(new DateInterval('P7D'));
        break;
    case '30d':
        $since = $now->sub(new DateInterval('P30D'));
        break;
    case '90d':
        $since = $now->sub(new DateInterval('P90D'));
        break;
    case 'all':
    default:
        $since = null;
        break;
}

$logRepository = new AuthLogRepository($db);
$logs = $logRepository->iterateRecent(
    $usernameFilter !== '' ? $usernameFilter : null,
    $successFilter,
    $actionFilter !== '' ? $actionFilter : null,
    $since,
    $serverIpFilter !== '' ? $serverIpFilter : null,
    $limit,
    0
);

$filename = 'mediamtx-auth-logs-' . (new DateTimeImmutable('now'))->format('Ymd-His') . '.csv';
header('Content-Type: text/csv; charset=UTF-8');
header('Content-Disposition: attachment; filename="' . $filename . '"');
header('Cache-Control: no-store, must-revalidate');
header('Pragma: no-cache');
header('Expires: 0');

echo "\xEF\xBB\xBF"; // UTF-8 BOM for Excel compatibility

$fp = fopen('php://output', 'w');
if ($fp === false) {
    exit;
}

$headerRow = [
    'occurred_at',
    'result',
    'requested_username',
    'resolved_username',
    'action',
    'path',
    'client_ip',
    'server_host',
    'server_ip',
    'status_code',
    'reason',
    'details_json',
];
fputcsv($fp, $headerRow, ',', '"', '');

$hostCache = [];
$writtenRows = 0;

foreach ($logs as $log) {
    $gatewayIpRaw = (string) ($log['gateway_ip'] ?? '');
    $host = '';
    if ($gatewayIpRaw !== '') {
        if (!array_key_exists($gatewayIpRaw, $hostCache)) {
            if (filter_var($gatewayIpRaw, FILTER_VALIDATE_IP)) {
                $reverse = gethostbyaddr($gatewayIpRaw);
                $hostCache[$gatewayIpRaw] = $reverse === false ? '' : (string) $reverse;
            } else {
                $hostCache[$gatewayIpRaw] = '';
            }
        }
        $host = $hostCache[$gatewayIpRaw];
    }

    $details = $log['details'] ?? null;
    if ($details !== null && !is_string($details)) {
        $details = json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    $row = [
        $log['occurred_at'] ?? '',
        ((int) ($log['success'] ?? 0)) === 1 ? 'success' : 'failure',
        $log['requested_username'] ?? '',
        $log['resolved_username'] ?? '',
        $log['action'] ?? '',
        $log['path'] ?? '',
        $log['ip_address'] ?? '',
        $host,
        $gatewayIpRaw,
        $log['status_code'] ?? '',
        $log['reason'] ?? '',
        is_string($details) ? $details : '',
    ];
    fputcsv($fp, $row, ',', '"', '');

    ++$writtenRows;
    if (($writtenRows % 500) === 0) {
        fflush($fp);
    }
}

fclose($fp);
exit;
