<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Services\AdminAuthService;
use MediamtxAuth\Support\RedisAuthCache;

$context = 'admin';
$bootstrap = require __DIR__ . '/../../bootstrap.php';
/** @var MediamtxAuth\Security\Security $security */
$security = $bootstrap['security'];
/** @var MediamtxAuth\Support\Logger $logger */
$logger = $bootstrap['logger'];
/** @var PDO $db */
$db = $bootstrap['db'];
/** @var array<string,mixed> $config */
$config = $bootstrap['config'];

$authService = new AdminAuthService(new AdminUserRepository($db), $security, $logger);

try {
    $admin = $authService->requireAuthenticated();
} catch (RuntimeException $e) {
    header('Location: login.php');
    exit;
}

$security->ensureSession();
$diagnostic = RedisAuthCache::diagnose($config);

$messages = $_SESSION['flash_success'] ?? [];
$errors = $_SESSION['flash_error'] ?? [];
unset($_SESSION['flash_success'], $_SESSION['flash_error']);

if (is_string($diagnostic['message'] ?? '') && $diagnostic['message'] !== '') {
    if (!empty($diagnostic['ping_ok']) && !empty($diagnostic['write_ok'])) {
        $messages[] = $diagnostic['message'];
    } else {
        $errors[] = $diagnostic['message'];
    }
}

function h(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function statusBadge(bool $ok, string $okLabel = 'OK', string $ngLabel = 'NG'): string
{
    $class = $ok ? 'badge badge-success' : 'badge badge-failure';
    return '<span class="' . $class . '">' . h($ok ? $okLabel : $ngLabel) . '</span>';
}

$rows = [
    'Redis キャッシュ' => !empty($diagnostic['enabled']) ? '有効' : '無効',
    'Redis クライアント' => (string) ($diagnostic['client_name'] ?? 'PHP stream socket'),
    'ソケット利用' => !empty($diagnostic['client_available']) ? '可能' : '不可',
    '接続先' => (string) ($diagnostic['host'] ?? '') . ':' . (string) ($diagnostic['port'] ?? ''),
    'データベース' => (string) ($diagnostic['database'] ?? 0),
    'キー接頭辞' => (string) ($diagnostic['prefix'] ?? ''),
    '認証キャッシュ TTL' => (string) ($diagnostic['auth_cache_ttl'] ?? 0) . ' 秒',
    'ユーザー名設定' => !empty($diagnostic['username_configured']) ? 'あり' : 'なし',
    'パスワード設定' => !empty($diagnostic['password_configured']) ? 'あり' : 'なし',
];

$checks = [
    'ソケット利用' => !empty($diagnostic['client_available']),
    'Redis 接続' => !empty($diagnostic['connected']),
    'Redis 認証' => !empty($diagnostic['authenticated']),
    'DB 選択' => !empty($diagnostic['database_selected']),
    'PING 応答' => !empty($diagnostic['ping_ok']),
    '一時キー書き込み/読み込み' => !empty($diagnostic['write_ok']),
    '一時キー削除' => !empty($diagnostic['delete_ok']),
];

ob_start();
?>
<div class="card">
    <h2>Redis 接続確認</h2>
    <p>現在の <code>config.php</code> に基づいて Redis の接続、PING、一時キーの読み書きを確認します。</p>
    <div class="actions" style="margin-bottom: 16px;">
        <a class="button button-secondary" href="redis.php">再確認</a>
    </div>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>項目</th>
                    <th>値</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($rows as $label => $value): ?>
                <tr>
                    <td><?= h($label) ?></td>
                    <td><?= h($value) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="card">
    <h2>確認結果</h2>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>チェック</th>
                    <th>結果</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($checks as $label => $ok): ?>
                <tr>
                    <td><?= h($label) ?></td>
                    <td><?= statusBadge($ok) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php if (is_string($diagnostic['error'] ?? null) && $diagnostic['error'] !== ''): ?>
        <p class="muted">エラー: <?= h($diagnostic['error']) ?></p>
    <?php endif; ?>
</div>
<?php
$content = (string) ob_get_clean();

$pageTitle = 'Redis 接続確認';
$username = $admin['username'] ?? null;
$successMessages = $messages;
$errorMessages = $errors;
$navActive = 'redis';

require __DIR__ . '/../../templates/admin/layout.php';
