<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AdminUserRepository;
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

if ($authService->isAuthenticated()) {
    header('Location: index.php');
    exit;
}

$errors = [];
$messages = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $security->assertCsrfToken($_POST['csrf_token'] ?? null);
        $security->enforceRequestMethod('POST');

        $username = (string) ($_POST['username'] ?? '');
        $password = (string) ($_POST['password'] ?? '');
        $otp = isset($_POST['otp']) ? (string) $_POST['otp'] : null;

        if ($authService->attemptLogin($username, $password, $otp)) {
            header('Location: index.php');
            exit;
        }

        $errors[] = 'ログインに失敗しました。入力内容を確認してください。';
    } catch (RuntimeException $e) {
        $logger->warn('ログイン処理中にエラーが発生しました', ['error' => $e->getMessage()]);
        $errors[] = 'リクエストが無効です。ページを再読み込みしてください。';
    }
}

$security->ensureSession();
$csrfToken = $security->getCsrfToken();

ob_start();
?>
<div class="card" style="max-width: 420px; margin: 80px auto;">
    <h2>管理者ログイン</h2>
    <form method="post" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
        <div class="form-grid">
            <div>
                <label for="username">ユーザー名</label>
                <input type="text" id="username" name="username" required autofocus>
            </div>
            <div>
                <label for="password">パスワード</label>
                <input type="password" id="password" name="password" required>
            </div>
            <div>
                <label for="otp">ワンタイムパスコード (OTP)</label>
                <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" id="otp" name="otp" placeholder="123456">
                <small class="form-hint">OTP を有効化している場合のみ入力してください。</small>
            </div>
        </div>
        <div class="actions" style="margin-top: 24px;">
            <button type="submit" class="button">ログイン</button>
        </div>
    </form>
</div>
<?php
$content = (string) ob_get_clean();

$pageTitle = 'Nyan Streaming Auth Server 管理ログイン';
$username = null;
$successMessages = $messages;
$errorMessages = $errors;

require __DIR__ . '/../../templates/admin/layout.php';
