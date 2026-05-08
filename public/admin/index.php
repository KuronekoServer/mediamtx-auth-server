<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxPublishDeniedIpRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Services\AdminAuthService;
use MediamtxAuth\Services\AdminDashboardService;

$context = 'admin';
$bootstrap = require __DIR__ . '/../../bootstrap.php';
/** @var MediamtxAuth\Security\Security $security */
$security = $bootstrap['security'];
/** @var MediamtxAuth\Support\Logger $logger */
$logger = $bootstrap['logger'];
/** @var MediamtxAuth\Support\RedisAuthCache $authCache */
$authCache = $bootstrap['auth_cache'];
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

$userRepo = new MediamtxUserRepository($db);
$ipRepo = new MediamtxAllowedIpRepository($db);
$permissionRepo = new MediamtxPermissionRepository($db);
$publishDeniedIpRepo = new MediamtxPublishDeniedIpRepository($db);
$dashboard = new AdminDashboardService($userRepo, $ipRepo, $permissionRepo, $publishDeniedIpRepo, $logger, $authCache);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $security->assertCsrfToken($_POST['csrf_token'] ?? null);
        $action = (string) ($_POST['action'] ?? '');
        $targetId = isset($_POST['user_id']) ? (int) $_POST['user_id'] : null;
        $redirectTo = null;

        switch ($action) {
            case 'create_user':
                $result = $dashboard->createUser($_POST);
                if ($result['ok']) {
                    $_SESSION['flash_success'] = array_merge($_SESSION['flash_success'] ?? [], $result['messages']);
                    if ($result['userId'] !== null) {
                        $redirectTo = 'index.php?user=' . urlencode((string) $result['userId']);
                    } else {
                        $redirectTo = 'index.php';
                    }
                } else {
                    $errors = array_merge($errors, $result['messages']);
                }
                break;
            case 'update_user':
                if ($targetId === null) {
                    $errors[] = '対象ユーザーが見つかりません。';
                    break;
                }
                $result = $dashboard->updateUser($targetId, $_POST);
                if ($result['ok']) {
                    $_SESSION['flash_success'] = array_merge($_SESSION['flash_success'] ?? [], $result['messages']);
                    $redirectTo = 'index.php?user=' . urlencode((string) $targetId);
                } else {
                    $errors = array_merge($errors, $result['messages']);
                }
                break;
            case 'delete_user':
                if ($targetId === null) {
                    $errors[] = '対象ユーザーが見つかりません。';
                    break;
                }
                $user = $userRepo->findById($targetId);
                if ($user === null) {
                    $errors[] = 'ユーザーが既に削除されています。';
                    break;
                }
                $dashboard->deleteUser($targetId, (string) $user['username']);
                $_SESSION['flash_success'] = array_merge($_SESSION['flash_success'] ?? [], ['ユーザーを削除しました。']);
                $redirectTo = 'index.php';
                break;
            default:
                $errors[] = '不明なアクションです。';
        }

        if ($redirectTo !== null) {
            header('Location: ' . $redirectTo);
            exit;
        }
    } catch (RuntimeException $e) {
        $logger->warn('管理画面の操作に失敗しました', ['error' => $e->getMessage()]);
        $errors[] = 'リクエストが無効です。ページを再読み込みしてください。';
    }
}

$users = $userRepo->all();
$selectedUserId = filter_input(INPUT_GET, 'user', FILTER_VALIDATE_INT);
$selectedUser = null;
$selectedIps = [];
$selectedPublishDeniedIps = [];
$selectedPermissions = [];

if ($selectedUserId !== null) {
    $selectedUser = $userRepo->findById($selectedUserId);
    if ($selectedUser !== null) {
        $selectedIps = $ipRepo->listByUser((int) $selectedUser['id']);
        $selectedPublishDeniedIps = $publishDeniedIpRepo->listByUser((int) $selectedUser['id']);
        $selectedPermissions = $permissionRepo->listByUser((int) $selectedUser['id']);
    }
}

$csrfToken = $security->getCsrfToken();

$isPostWithErrors = $_SERVER['REQUEST_METHOD'] === 'POST' && $errors !== [];
$postedAction = (string) ($_POST['action'] ?? '');

$permissionText = '';
if ($isPostWithErrors && isset($_POST['permissions_raw'])) {
    $permissionText = (string) $_POST['permissions_raw'];
} elseif ($selectedPermissions !== []) {
    $lines = [];
    foreach ($selectedPermissions as $permission) {
        $prefix = $permission['is_regex'] ? '~' : '';
        $lines[] = $permission['action'] . ',' . $prefix . $permission['path'];
    }
    $permissionText = implode("\n", $lines);
}

$allowedIpsText = '';
if ($isPostWithErrors && isset($_POST['allowed_ips'])) {
    $allowedIpsText = (string) $_POST['allowed_ips'];
} elseif ($selectedIps !== []) {
    $allowedIpsText = implode("\n", $selectedIps);
}

$publishDeniedIpsText = '';
if ($isPostWithErrors && isset($_POST['publish_denied_ips'])) {
    $publishDeniedIpsText = (string) $_POST['publish_denied_ips'];
} elseif ($selectedPublishDeniedIps !== []) {
    $publishDeniedIpsText = implode("\n", $selectedPublishDeniedIps);
}

$formUsername = (string) ($selectedUser['username'] ?? '');
if ($isPostWithErrors && isset($_POST['username'])) {
    $formUsername = (string) $_POST['username'];
}

$allowAnonymousChecked = $selectedUser ? ((int) $selectedUser['allow_anonymous']) === 1 : false;
if ($isPostWithErrors) {
    $allowAnonymousChecked = isset($_POST['allow_anonymous']) && $_POST['allow_anonymous'] === '1';
}

$isActiveChecked = $selectedUser ? ((int) $selectedUser['is_active']) === 1 : true;
if ($isPostWithErrors) {
    $isActiveChecked = isset($_POST['is_active']) && $_POST['is_active'] === '1';
}

ob_start();
?>
<div class="card">
    <h2>MediaMTX アカウント一覧</h2>
    <p>MediaMTX の HTTP 認証に利用されるアカウントを管理します。</p>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>ユーザー名</th>
                    <th>匿名許可</th>
                    <th>有効</th>
                    <th>更新日</th>
                    <th></th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($users as $user): ?>
                <tr>
                    <td><?= htmlspecialchars((string) $user['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><?= htmlspecialchars((string) $user['username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><?= ((int) $user['allow_anonymous']) === 1 ? 'はい' : 'いいえ' ?></td>
                    <td><?= ((int) $user['is_active']) === 1 ? '有効' : '停止' ?></td>
                    <td><?= htmlspecialchars((string) ($user['updated_at'] ?? $user['created_at'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><a class="button button-secondary" href="?user=<?= urlencode((string) $user['id']) ?>">編集</a></td>
                </tr>
            <?php endforeach; ?>
            <?php if ($users === []): ?>
                <tr><td colspan="6">まだユーザーが登録されていません。</td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="card">
    <h2><?= $selectedUser ? 'ユーザー編集' : '新規ユーザー作成' ?></h2>
    <form method="post" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <?php if ($selectedUser): ?>
            <input type="hidden" name="user_id" value="<?= htmlspecialchars((string) $selectedUser['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <?php endif; ?>
        <div class="form-grid two-columns">
            <div>
                <label for="username">ユーザー名</label>
                <input type="text" id="username" name="username" value="<?= htmlspecialchars($formUsername, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" required>
            </div>
            <div>
                <label for="password">パスワード <?= $selectedUser ? '(変更時のみ)' : '' ?></label>
                <input type="password" id="password" name="password" autocomplete="new-password">
                <small class="form-hint">匿名アクセスを許可する場合は空欄のままで構いません。</small>
            </div>
            <div>
                <label for="password_confirm">パスワード確認</label>
                <input type="password" id="password_confirm" name="password_confirm" autocomplete="new-password">
            </div>
            <div class="checkbox">
                <input type="checkbox" id="allow_anonymous" name="allow_anonymous" value="1" <?= $allowAnonymousChecked ? 'checked' : '' ?>>
                <label for="allow_anonymous" style="margin:0;">匿名アクセスを許可 (ユーザー名 "any" または空)</label>
            </div>
            <div class="checkbox">
                <input type="checkbox" id="is_active" name="is_active" value="1" <?= $isActiveChecked ? 'checked' : '' ?>>
                <label for="is_active" style="margin:0;">このアカウントを有効化</label>
            </div>
        </div>
        <div class="form-grid" style="margin-top: 16px;">
            <div>
                <label for="allowed_ips">許可IP (1行1IP, 空欄=制限なし)</label>
                <textarea id="allowed_ips" name="allowed_ips" placeholder="192.168.0.10&#10;2001:db8::1"><?= htmlspecialchars($allowedIpsText, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></textarea>
            </div>
            <div>
                <label for="publish_denied_ips">publish 拒否IP (1行1IP, 空欄=拒否なし)</label>
                <textarea id="publish_denied_ips" name="publish_denied_ips" placeholder="192.168.0.20&#10;2001:db8::2"><?= htmlspecialchars($publishDeniedIpsText, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></textarea>
                <small>この一覧に含まれる IP は publish のみ拒否します。匿名アクセスを許可した any ユーザーにも設定できます。</small>
            </div>
        </div>
        <div class="form-grid" style="margin-top: 16px;">
            <div>
                <label for="permissions_raw">権限 (action,path) ※path が ~ で始まると正規表現</label>
                <textarea id="permissions_raw" name="permissions_raw" placeholder="publish,~^cam[0-9]+$&#10;read,live/camera1&#10;playback,"><?= htmlspecialchars($permissionText, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></textarea>
                <small>action は publish/read/playback/api/metrics/pprof から選択してください。</small>
            </div>
        </div>
        <div class="actions" style="margin-top: 24px;">
            <button type="submit" name="action" value="<?= $selectedUser ? 'update_user' : 'create_user' ?>" class="button"><?= $selectedUser ? '保存する' : '作成する' ?></button>
            <?php if ($selectedUser): ?>
                <button type="submit" name="action" value="delete_user" class="button button-secondary" data-confirm="本当に削除しますか？">削除する</button>
            <?php endif; ?>
        </div>
    </form>
</div>

<div class="card">
    <h2>入力ルール</h2>
    <ul>
        <li>権限の path に <code>~</code> を付けると正規表現マッチになります。</li>
        <li>path を空欄にするとすべてのパスを許可します。</li>
        <li>匿名アクセスを許可するとパスワードなしでもユーザー名 <code>any</code> / 空文字で認証可能です。</li>
        <li>publish 拒否IP は publish のみに適用され、read/playback などには影響しません。</li>
        <li>パスワードは最低8文字を推奨します。</li>
    </ul>
</div>
<?php
$content = (string) ob_get_clean();

$pageTitle = 'Nyan Streaming Auth Server 管理ダッシュボード';
$username = $admin['username'] ?? null;
$successMessages = $messages;
$errorMessages = $errors;
$navActive = 'nyan_streaming';

require __DIR__ . '/../../templates/admin/layout.php';
