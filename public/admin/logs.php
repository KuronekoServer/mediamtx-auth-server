<?php
declare(strict_types=1);

use DateInterval;
use DateTimeImmutable;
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
    $admin = $authService->requireAuthenticated();
} catch (RuntimeException $e) {
    header('Location: login.php');
    exit;
}

$security->ensureSession();
$messages = $_SESSION['flash_success'] ?? [];
$errors = $_SESSION['flash_error'] ?? [];
unset($_SESSION['flash_success'], $_SESSION['flash_error']);

$usernameFilter = trim((string) ($_GET['username'] ?? ''));
$resultFilter = (string) ($_GET['result'] ?? 'all');
$periodFilter = (string) ($_GET['period'] ?? '24h');
$actionFilter = trim((string) ($_GET['action'] ?? ''));
$serverIpFilter = trim((string) ($_GET['server_ip'] ?? ''));
$page = max(1, (int) ($_GET['page'] ?? 1));

$allowedResults = ['all', 'success', 'failure'];
if (!in_array($resultFilter, $allowedResults, true)) {
    $resultFilter = 'all';
}

$allowedPeriods = ['1h', '24h', '7d', '30d', '90d', 'all'];
if (!in_array($periodFilter, $allowedPeriods, true)) {
    $periodFilter = '24h';
}

$logRepository = new AuthLogRepository($db);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $security->assertCsrfToken($_POST['csrf_token'] ?? null);
        $action = (string) ($_POST['action'] ?? '');
        switch ($action) {
            case 'purge_logs':
                $purgeDays = (int) ($_POST['purge_days'] ?? 30);
                $purgeAllowed = [7, 30, 90, 180];
                if (!in_array($purgeDays, $purgeAllowed, true)) {
                    $purgeDays = 30;
                }
                $threshold = (new DateTimeImmutable('now'))->sub(new DateInterval('P' . $purgeDays . 'D'));
                $deleted = $logRepository->pruneOlderThan($threshold);
                $_SESSION['flash_success'] = ['認証ログを ' . $deleted . ' 件削除しました。'];
                $query = http_build_query(array_filter([
                    'username' => (string) ($_POST['filter_username'] ?? ''),
                    'result' => (string) ($_POST['filter_result'] ?? 'all'),
                    'period' => (string) ($_POST['filter_period'] ?? '24h'),
                    'action' => (string) ($_POST['filter_action'] ?? ''),
                    'server_ip' => (string) ($_POST['filter_server_ip'] ?? ''),
                ], static fn($value) => $value !== '' && $value !== 'all'));
                $redirect = 'logs.php' . ($query !== '' ? '?' . $query : '');
                header('Location: ' . $redirect);
                exit;
            default:
                $errors[] = '不明な操作です。';
        }
    } catch (RuntimeException $e) {
        $logger->warn('認証ログ操作でエラー', ['error' => $e->getMessage()]);
        $errors[] = 'リクエストが無効です。ページを再読み込みしてください。';
    }
}

$successFilter = null;
if ($resultFilter === 'success') {
    $successFilter = true;
} elseif ($resultFilter === 'failure') {
    $successFilter = false;
}

$since = null;
$now = new DateTimeImmutable('now');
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

$perPage = 50;
$totalCount = $logRepository->countByFilters(
    $usernameFilter !== '' ? $usernameFilter : null,
    $successFilter,
    $actionFilter !== '' ? $actionFilter : null,
    $since,
    $serverIpFilter !== '' ? $serverIpFilter : null
);

$totalPages = $perPage > 0 ? (int) max(1, ceil($totalCount / $perPage)) : 1;
if ($page > $totalPages) {
    $page = $totalPages;
}
$offset = ($page - 1) * $perPage;

$logs = $logRepository->findRecent(
    $usernameFilter !== '' ? $usernameFilter : null,
    $successFilter,
    $actionFilter !== '' ? $actionFilter : null,
    $since,
    $serverIpFilter !== '' ? $serverIpFilter : null,
    $perPage,
    $offset
);

$reasonLabels = [
    'success' => '成功',
    'missing_action' => 'action 欠落',
    'invalid_json' => 'JSON エラー',
    'invalid_payload' => 'ペイロード不正',
    'invalid_body' => '本文読み取り失敗',
    'user_not_found' => 'ユーザー不明',
    'invalid_password' => 'パスワード不一致',
    'ip_not_allowed' => 'IP 拒否',
    'publish_ip_denied' => 'publish IP 拒否',
    'permission_denied' => '権限拒否',
    'server_error' => '内部エラー',
    'unsupported_media_type' => 'Content-Type 不正',
];

$csrfToken = $security->getCsrfToken();

ob_start();
?>
<div class="card">
    <h2>認証ログ</h2>
    <p>MediaMTX からの認証リクエスト履歴を最新 200 件まで表示します。</p>
    <form method="get" class="filters" autocomplete="off">
        <input type="hidden" name="page" value="1">
        <div class="filters__field">
            <label for="filter_username">ユーザー名フィルター</label>
            <input type="text" id="filter_username" name="username" value="<?= htmlspecialchars($usernameFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        </div>
        <div class="filters__field">
            <label for="filter_action">Action</label>
            <input type="text" id="filter_action" name="action" value="<?= htmlspecialchars($actionFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" placeholder="例) publish">
        </div>
        <div class="filters__field">
            <label for="filter_result">結果</label>
            <select id="filter_result" name="result">
                <option value="all"<?= $resultFilter === 'all' ? ' selected' : '' ?>>すべて</option>
                <option value="success"<?= $resultFilter === 'success' ? ' selected' : '' ?>>成功のみ</option>
                <option value="failure"<?= $resultFilter === 'failure' ? ' selected' : '' ?>>失敗のみ</option>
            </select>
        </div>
        <div class="filters__field">
            <label for="filter_period">期間</label>
            <select id="filter_period" name="period">
                <option value="1h"<?= $periodFilter === '1h' ? ' selected' : '' ?>>過去1時間</option>
                <option value="24h"<?= $periodFilter === '24h' ? ' selected' : '' ?>>過去24時間</option>
                <option value="7d"<?= $periodFilter === '7d' ? ' selected' : '' ?>>過去7日</option>
                <option value="30d"<?= $periodFilter === '30d' ? ' selected' : '' ?>>過去30日</option>
                <option value="90d"<?= $periodFilter === '90d' ? ' selected' : '' ?>>過去90日</option>
                <option value="all"<?= $periodFilter === 'all' ? ' selected' : '' ?>>全期間</option>
            </select>
        </div>
        <div class="filters__field">
            <label for="filter_server_ip">サーバー IP</label>
            <input type="text" id="filter_server_ip" name="server_ip" value="<?= htmlspecialchars($serverIpFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" placeholder="例) 192.168.0.10">
        </div>
        <div class="filters__actions">
            <button type="submit" class="button button-secondary">フィルター</button>
        </div>
    </form>
</div>

<div class="card">
    <h2>ログ一覧</h2>
    <?php $logCount = count($logs); ?>
    <p class="muted" style="margin-top: 0;">フィルター結果: <?= htmlspecialchars((string) $totalCount, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> 件中 <?= htmlspecialchars((string) $logCount, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> 件を表示 (<?= htmlspecialchars((string) $page, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>/<?= htmlspecialchars((string) $totalPages, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> ページ)。</p>
    <form method="get" action="logs_export.php" class="filters filters--compact" autocomplete="off" style="margin-bottom: 16px;">
        <input type="hidden" name="username" value="<?= htmlspecialchars($usernameFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="result" value="<?= htmlspecialchars($resultFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="period" value="<?= htmlspecialchars($periodFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="action" value="<?= htmlspecialchars($actionFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="server_ip" value="<?= htmlspecialchars($serverIpFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <div class="filters__field">
            <label for="export_limit">最大件数</label>
            <select id="export_limit" name="limit">
                <option value="500">500 件</option>
                <option value="1000" selected>1,000 件</option>
                <option value="5000">5,000 件</option>
                <option value="20000">20,000 件</option>
            </select>
        </div>
        <div class="filters__actions">
            <button type="submit" class="button">CSV ダウンロード</button>
        </div>
    </form>
    <form method="post" class="filters filters--compact" autocomplete="off" style="margin-bottom: 16px;">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="filter_username" value="<?= htmlspecialchars($usernameFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="filter_result" value="<?= htmlspecialchars($resultFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="filter_period" value="<?= htmlspecialchars($periodFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="filter_action" value="<?= htmlspecialchars($actionFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="filter_server_ip" value="<?= htmlspecialchars($serverIpFilter, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="page" value="<?= htmlspecialchars((string) $page, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="action" value="purge_logs">
        <div class="filters__field">
            <label for="purge_days">古いログを削除</label>
            <select id="purge_days" name="purge_days">
                <option value="7">7日より前</option>
                <option value="30" selected>30日より前</option>
                <option value="90">90日より前</option>
                <option value="180">180日より前</option>
            </select>
        </div>
        <div class="filters__actions">
            <button type="submit" class="button button-secondary" onclick="return confirm('指定期間より前のログを削除します。続行しますか？');">削除</button>
        </div>
    </form>
    <div class="table-responsive">
        <?php $hostCache = []; ?>
        <table class="table">
            <thead>
                <tr>
                    <th>日時</th>
                    <th>結果</th>
                    <th>要求ユーザー</th>
                    <th>解決ユーザー</th>
                    <th>Action</th>
                    <th>Path</th>
                    <th>クライアント IP</th>
                    <th>MediaMTX サーバー</th>
                    <th>ステータス</th>
                    <th>理由</th>
                    <th>詳細</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($logs as $log): ?>
                <?php
                    $occurred = htmlspecialchars((string) $log['occurred_at'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $requestedUser = htmlspecialchars((string) $log['requested_username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $resolvedUser = htmlspecialchars((string) ($log['resolved_username'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $action = htmlspecialchars((string) $log['action'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $path = htmlspecialchars((string) $log['path'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $ip = htmlspecialchars((string) $log['ip_address'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $gatewayIpRaw = (string) ($log['gateway_ip'] ?? '');
                    $gatewayIp = $gatewayIpRaw !== '' ? htmlspecialchars($gatewayIpRaw, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') : '';
                    $status = (int) $log['status_code'];
                    $success = (int) $log['success'] === 1;
                    $reasonKey = (string) $log['reason'];
                    $reason = htmlspecialchars($reasonLabels[$reasonKey] ?? $reasonKey, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $detailsRaw = $log['details'] ?? null;
                    $detailsText = '';
                    if (is_string($detailsRaw) && $detailsRaw !== '') {
                        $decoded = json_decode($detailsRaw, true);
                        if (is_array($decoded)) {
                            $pairs = [];
                            foreach ($decoded as $key => $value) {
                                if ($value === null || $value === '') {
                                    continue;
                                }
                                if (is_scalar($value)) {
                                    $pairs[] = htmlspecialchars((string) $key, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . ': ' . htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                                } elseif (is_array($value)) {
                                    $pairs[] = htmlspecialchars((string) $key, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . ': ' . htmlspecialchars(json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                                }
                            }
                            $detailsText = implode('<br>', $pairs);
                        } else {
                            $detailsText = htmlspecialchars($detailsRaw, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                        }
                    }
                    $statusHtml = htmlspecialchars((string) $status, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                ?>
                <tr>
                    <td><?= $occurred ?></td>
                    <td>
                        <?php if ($success): ?>
                            <span class="badge badge-success">成功</span>
                        <?php else: ?>
                            <span class="badge badge-failure">失敗</span>
                        <?php endif; ?>
                    </td>
                    <td><?= $requestedUser !== '' ? $requestedUser : '<span class="muted">(空)</span>' ?></td>
                    <td><?= $resolvedUser !== '' ? $resolvedUser : '<span class="muted">-</span>' ?></td>
                    <td><?= $action !== '' ? $action : '<span class="muted">(なし)</span>' ?></td>
                    <td><?= $path !== '' ? $path : '<span class="muted">(なし)</span>' ?></td>
                    <td><?= $ip !== '' ? $ip : '<span class="muted">(未設定)</span>' ?></td>
                    <td>
                        <?php
                            if ($gatewayIpRaw === '') {
                                echo '<span class="muted">-</span>';
                            } else {
                                if (!array_key_exists($gatewayIpRaw, $hostCache)) {
                                    if (filter_var($gatewayIpRaw, FILTER_VALIDATE_IP)) {
                                        $resolved = gethostbyaddr($gatewayIpRaw);
                                        $hostCache[$gatewayIpRaw] = $resolved === false ? null : $resolved;
                                    } else {
                                        $hostCache[$gatewayIpRaw] = null;
                                    }
                                }
                                $host = $hostCache[$gatewayIpRaw];
                                if ($host !== null && $host !== $gatewayIpRaw) {
                                    echo htmlspecialchars($host, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . ' (' . $gatewayIp . ')';
                                } else {
                                    echo $gatewayIp;
                                }
                            }
                        ?>
                    </td>
                    <td><?= $statusHtml ?></td>
                    <td><?= $reason ?></td>
                    <td><?= $detailsText !== '' ? $detailsText : '<span class="muted">-</span>' ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if ($logs === []): ?>
                <tr><td colspan="11">表示できるログがありません。</td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if ($totalPages > 1): ?>
        <?php
            $queryBase = [
                'username' => $usernameFilter,
                'result' => $resultFilter,
                'period' => $periodFilter,
                'action' => $actionFilter,
                'server_ip' => $serverIpFilter,
            ];
            $buildPageUrl = static function (int $targetPage) use ($queryBase): string {
                $query = array_merge($queryBase, ['page' => $targetPage]);
                $filtered = array_filter($query, static fn($value) => $value !== '' && $value !== null && $value !== 'all');
                if (($queryBase['result'] ?? 'all') !== 'all') {
                    $filtered['result'] = $queryBase['result'];
                }
                if (($queryBase['period'] ?? 'all') !== 'all') {
                    $filtered['period'] = $queryBase['period'];
                }
                $queryString = http_build_query($filtered);
                return 'logs.php' . ($queryString !== '' ? '?' . $queryString : '');
            };
        ?>
        <nav class="pagination" aria-label="認証ログ ページネーション">
            <a class="pagination__link<?= $page <= 1 ? ' disabled' : '' ?>" href="<?= $page <= 1 ? '#' : htmlspecialchars($buildPageUrl($page - 1), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" aria-disabled="<?= $page <= 1 ? 'true' : 'false' ?>">&laquo; 前へ</a>
            <span class="pagination__status">ページ <?= htmlspecialchars((string) $page, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> / <?= htmlspecialchars((string) $totalPages, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></span>
            <a class="pagination__link<?= $page >= $totalPages ? ' disabled' : '' ?>" href="<?= $page >= $totalPages ? '#' : htmlspecialchars($buildPageUrl($page + 1), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" aria-disabled="<?= $page >= $totalPages ? 'true' : 'false' ?>">次へ &raquo;</a>
        </nav>
    <?php endif; ?>
</div>
<?php
$content = (string) ob_get_clean();
$pageTitle = '認証ログ';
$navActive = 'logs';
$username = $admin['username'] ?? null;
$successMessages = (array) $messages;
$errorMessages = (array) $errors;
require __DIR__ . '/../../templates/admin/layout.php';
