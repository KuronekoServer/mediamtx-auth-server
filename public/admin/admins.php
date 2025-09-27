<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Services\AdminAuthService;
use MediamtxAuth\Services\AdminUserManagementService;
use MediamtxAuth\Security\Totp;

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

$adminRepo = new AdminUserRepository($db);
$authService = new AdminAuthService($adminRepo, $security, $logger, new Totp());

try {
    $currentAdmin = $authService->requireAuthenticated();
} catch (RuntimeException $e) {
    header('Location: login.php');
    exit;
}

$management = new AdminUserManagementService($adminRepo, $security, $logger, new Totp());
$security->ensureSession();

if (!isset($_SESSION['otp_setup']) || !is_array($_SESSION['otp_setup'])) {
    $_SESSION['otp_setup'] = [];
}

// Expire pending OTP secrets after 10 minutes
foreach ($_SESSION['otp_setup'] as $id => $data) {
    $createdAt = isset($data['created_at']) ? (int) $data['created_at'] : 0;
    if ($createdAt === 0 || (time() - $createdAt) > 600) {
        unset($_SESSION['otp_setup'][$id]);
    }
}

$messages = $_SESSION['flash_success'] ?? [];
$errors = $_SESSION['flash_error'] ?? [];
unset($_SESSION['flash_success'], $_SESSION['flash_error']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $security->assertCsrfToken($_POST['csrf_token'] ?? null);
        $action = (string) ($_POST['action'] ?? '');
        $targetId = isset($_POST['admin_id']) ? (int) $_POST['admin_id'] : null;

        switch ($action) {
            case 'create_admin':
                $result = $management->createAdmin($_POST);
                $_SESSION['flash_' . ($result['ok'] ? 'success' : 'error')] = $result['messages'];
                header('Location: admins.php');
                exit;

            case 'reset_password':
                if ($targetId === null) {
                    $_SESSION['flash_error'] = ['対象の管理者が指定されていません。'];
                    header('Location: admins.php');
                    exit;
                }
                $result = $management->resetPassword($targetId, $_POST);
                $_SESSION['flash_' . ($result['ok'] ? 'success' : 'error')] = $result['messages'];
                header('Location: admins.php?admin=' . urlencode((string) $targetId));
                exit;

            case 'start_otp':
                if ($targetId === null) {
                    $_SESSION['flash_error'] = ['対象の管理者が指定されていません。'];
                    header('Location: admins.php');
                    exit;
                }
                $secret = $management->getTotp()->generateSecret();
                $_SESSION['otp_setup'][$targetId] = [
                    'secret' => $secret,
                    'created_at' => time(),
                ];
                $_SESSION['flash_success'] = ['OTP セットアップを開始しました。認証アプリに登録し、コードを入力してください。'];
                header('Location: admins.php?admin=' . urlencode((string) $targetId));
                exit;

            case 'cancel_otp':
                if ($targetId !== null && isset($_SESSION['otp_setup'][$targetId])) {
                    unset($_SESSION['otp_setup'][$targetId]);
                    $_SESSION['flash_success'] = ['OTP セットアップをキャンセルしました。'];
                }
                header('Location: admins.php' . ($targetId !== null ? '?admin=' . urlencode((string) $targetId) : ''));
                exit;

            case 'confirm_otp':
                if ($targetId === null) {
                    $_SESSION['flash_error'] = ['対象の管理者が指定されていません。'];
                    header('Location: admins.php');
                    exit;
                }
                if (!isset($_SESSION['otp_setup'][$targetId]['secret'])) {
                    $_SESSION['flash_error'] = ['OTP セットアップ情報が見つかりません。再度やり直してください。'];
                    header('Location: admins.php?admin=' . urlencode((string) $targetId));
                    exit;
                }
                $secret = (string) $_SESSION['otp_setup'][$targetId]['secret'];
                $code = (string) ($_POST['otp_code'] ?? '');
                $result = $management->verifyAndEnableOtp($targetId, $secret, $code);
                if ($result['ok']) {
                    unset($_SESSION['otp_setup'][$targetId]);
                }
                $_SESSION['flash_' . ($result['ok'] ? 'success' : 'error')] = $result['messages'];
                header('Location: admins.php?admin=' . urlencode((string) $targetId));
                exit;

            case 'disable_otp':
                if ($targetId === null) {
                    $_SESSION['flash_error'] = ['対象の管理者が指定されていません。'];
                    header('Location: admins.php');
                    exit;
                }
                unset($_SESSION['otp_setup'][$targetId]);
                $result = $management->disableOtp($targetId);
                $_SESSION['flash_' . ($result['ok'] ? 'success' : 'error')] = $result['messages'];
                header('Location: admins.php?admin=' . urlencode((string) $targetId));
                exit;

            default:
                $_SESSION['flash_error'] = ['不明な操作です。'];
                header('Location: admins.php');
                exit;
        }
    } catch (RuntimeException $e) {
        $logger->warn('管理者管理操作でエラーが発生しました', ['error' => $e->getMessage()]);
        $_SESSION['flash_error'] = ['リクエストが無効です。ページを再読み込みしてください。'];
        header('Location: admins.php');
        exit;
    }
}

$admins = $management->listAdmins();
$selectedAdminId = filter_input(INPUT_GET, 'admin', FILTER_VALIDATE_INT);
$selectedAdmin = null;
if ($selectedAdminId !== null) {
    $selectedAdmin = $adminRepo->findById($selectedAdminId);
    if ($selectedAdmin === null) {
        $errors[] = '指定された管理者は存在しません。';
    }
}

$csrfToken = $security->getCsrfToken();
$otpIssuer = (string) ($config['admin']['otp_issuer'] ?? 'MediaMTX Admin');
$pendingOtpSecret = null;
$pendingOtpUri = null;
if ($selectedAdminId !== null && $selectedAdmin !== null && isset($_SESSION['otp_setup'][$selectedAdminId]['secret'])) {
    $pendingOtpSecret = (string) $_SESSION['otp_setup'][$selectedAdminId]['secret'];
    $label = sprintf('%s@%s', $selectedAdmin['username'], $_SERVER['HTTP_HOST'] ?? 'localhost');
    $pendingOtpUri = $management->getTotp()->buildOtpAuthUri($label, $otpIssuer, $pendingOtpSecret);
}

ob_start();
?>
<div class="card">
    <h2>管理者アカウント一覧</h2>
    <p>ログイン可能な管理者アカウントを一覧表示します。</p>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>ユーザー名</th>
                    <th>OTP</th>
                    <th>作成日</th>
                    <th>更新日</th>
                    <th></th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($admins as $admin): ?>
                <tr>
                    <td><?= htmlspecialchars((string) $admin['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><?= htmlspecialchars((string) $admin['username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><?= ((int) $admin['otp_enabled']) === 1 ? '有効' : '無効' ?></td>
                    <td><?= htmlspecialchars((string) ($admin['created_at'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><?= htmlspecialchars((string) ($admin['updated_at'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td><a class="button button-secondary" href="admins.php?admin=<?= urlencode((string) $admin['id']) ?>">編集</a></td>
                </tr>
            <?php endforeach; ?>
            <?php if ($admins === []): ?>
                <tr><td colspan="6">管理者アカウントが存在しません。</td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="card">
    <h2>新規管理者の追加</h2>
    <form method="post" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="action" value="create_admin">
        <div class="form-grid two-columns">
            <div>
                <label for="new_admin_username">ユーザー名</label>
                <input type="text" id="new_admin_username" name="username" required>
                <small class="form-hint">英数字と記号 (._:@-) を使用できます。</small>
            </div>
            <div>
                <label for="new_admin_password">パスワード</label>
                <input type="password" id="new_admin_password" name="password" required>
                <small class="form-hint">12文字以上にしてください。</small>
            </div>
            <div>
                <label for="new_admin_password_confirm">パスワード確認</label>
                <input type="password" id="new_admin_password_confirm" name="password_confirm" required>
            </div>
        </div>
        <div class="actions" style="margin-top: 24px;">
            <button type="submit" class="button">管理者を追加する</button>
        </div>
    </form>
</div>

<?php if ($selectedAdmin !== null): ?>
<div class="card">
    <h2>管理者設定: <?= htmlspecialchars((string) $selectedAdmin['username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></h2>
    <p>ID: <?= htmlspecialchars((string) $selectedAdmin['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>

    <h3>パスワード変更</h3>
    <form method="post" autocomplete="off" style="margin-bottom: 24px;">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <input type="hidden" name="action" value="reset_password">
        <input type="hidden" name="admin_id" value="<?= htmlspecialchars((string) $selectedAdmin['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <div class="form-grid two-columns">
            <div>
                <label for="new_password">新しいパスワード</label>
                <input type="password" id="new_password" name="new_password" required>
                <small class="form-hint">12文字以上にしてください。</small>
            </div>
            <div>
                <label for="new_password_confirm">新しいパスワード確認</label>
                <input type="password" id="new_password_confirm" name="new_password_confirm" required>
            </div>
        </div>
        <div class="actions" style="margin-top: 16px;">
            <button type="submit" class="button">パスワードを更新</button>
        </div>
    </form>

    <h3>ワンタイムパスワード (OTP)</h3>
    <p>現在の状態: <strong><?= ((int) ($selectedAdmin['otp_enabled'] ?? 0)) === 1 ? '有効' : '無効' ?></strong></p>

    <?php if ($pendingOtpSecret !== null): ?>
        <div class="alert alert-success">
            <p>以下のシークレットを認証アプリに登録し、発行された 6 桁コードを入力して有効化してください。</p>
            <p><strong>シークレット:</strong> <code><?= htmlspecialchars($pendingOtpSecret, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></code></p>
            <?php if ($pendingOtpUri !== null): ?>
                <p><strong>otpauth URI:</strong> <code><?= htmlspecialchars($pendingOtpUri, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></code></p>
            <?php endif; ?>
        </div>
        <form method="post" autocomplete="off" style="margin-bottom: 16px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
            <input type="hidden" name="admin_id" value="<?= htmlspecialchars((string) $selectedAdmin['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
            <label for="otp_code">認証アプリの 6 桁コード</label>
            <input type="text" id="otp_code" name="otp_code" inputmode="numeric" pattern="[0-9]*" maxlength="6" required>
            <div class="actions" style="margin-top: 12px;">
                <button type="submit" name="action" value="confirm_otp" class="button">OTP を有効化</button>
                <button type="submit" name="action" value="cancel_otp" class="button button-secondary">キャンセル</button>
            </div>
        </form>
    <?php else: ?>
        <form method="post" style="margin-bottom: 16px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
            <input type="hidden" name="admin_id" value="<?= htmlspecialchars((string) $selectedAdmin['id'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
            <div class="actions">
                <button type="submit" name="action" value="start_otp" class="button">OTP セットアップを開始</button>
                <?php if ((int) ($selectedAdmin['otp_enabled'] ?? 0) === 1): ?>
                    <button type="submit" name="action" value="disable_otp" class="button button-secondary" data-confirm="OTP を無効化しますか？">OTP を無効化</button>
                <?php endif; ?>
            </div>
        </form>
    <?php endif; ?>
</div>
<?php endif; ?>
<?php
$content = (string) ob_get_clean();

$pageTitle = '管理者アカウント管理';
$username = $currentAdmin['username'] ?? null;
$successMessages = array_merge($messages, $_SESSION['flash_success'] ?? []);
$errorMessages = array_merge($errors, $_SESSION['flash_error'] ?? []);
unset($_SESSION['flash_success'], $_SESSION['flash_error']);
$navActive = 'admins';

require __DIR__ . '/../../templates/admin/layout.php';
