<?php
declare(strict_types=1);

use MediamtxAuth\Autoloader;
use MediamtxAuth\Database\Database;
use MediamtxAuth\Database\SchemaManager;
use MediamtxAuth\Repositories\AdminUserRepository;
use MediamtxAuth\Security\Security;
use MediamtxAuth\Support\Logger;

$context = 'setup';
require __DIR__ . '/src/Autoloader.php';
Autoloader::register();

$configPath = __DIR__ . '/config.php';
$configExamplePath = __DIR__ . '/config.example.php';
$configExists = is_file($configPath);
$config = $configExists ? require $configPath : require $configExamplePath;

$logger = new Logger($config['logging']['level'] ?? 'error');
$security = new Security($config, 'setup', $logger);
$security->applyHttpHeaders();
$security->runRequestGuards();
$security->ensureSession();
$csrfToken = $security->getCsrfToken();

$errors = [];
$messages = [];

$db = null;
$adminRepo = null;
$adminCount = null;
$setupLocked = false;

if ($configExists) {
    try {
        $db = Database::getInstance($config['db'], $logger);
        SchemaManager::migrate($db);
        $adminRepo = new AdminUserRepository($db);
        $adminCount = $adminRepo->countActive();
        $setupLocked = $adminCount !== null && (int) $adminCount > 0;
    } catch (Throwable $e) {
        $errors[] = 'データベースに接続できません: ' . $e->getMessage();
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($setupLocked) {
        http_response_code(403);
        $errors[] = 'セットアップは既に完了しています。setup.php を削除するか、アクセス制限を行ってください。';
    } else {
        try {
            $security->assertCsrfToken($_POST['csrf_token'] ?? null);
            $action = (string) ($_POST['action'] ?? '');

            if ($action === 'write_config' && !$configExists) {
                $result = handleConfigCreation($_POST, $logger);
                if ($result['ok']) {
                    $_SESSION['setup_success'] = $result['messages'];
                    header('Location: setup.php');
                    exit;
                }
                $errors = array_merge($errors, $result['messages']);
            } elseif ($action === 'create_admin' && $configExists && $db instanceof PDO && $adminRepo instanceof AdminUserRepository) {
                $result = handleAdminCreation($_POST, $adminRepo, $logger);
                if ($result['ok']) {
                    $_SESSION['setup_success'] = $result['messages'];
                    header('Location: setup.php');
                    exit;
                }
                $errors = array_merge($errors, $result['messages']);
            } else {
                $errors[] = '不正な操作です。';
            }
        } catch (RuntimeException $e) {
            $errors[] = 'リクエスト検証に失敗しました: ' . $e->getMessage();
        }
    }
}

if (isset($_SESSION['setup_success'])) {
    $messages = array_merge($messages, (array) $_SESSION['setup_success']);
    unset($_SESSION['setup_success']);
}

function handleConfigCreation(array $input, Logger $logger): array
{
    $messages = [];
    $dbHost = trim((string) ($input['db_host'] ?? ''));
    $dbPort = (int) ($input['db_port'] ?? 3306);
    $dbName = trim((string) ($input['db_name'] ?? ''));
    $dbUser = trim((string) ($input['db_user'] ?? ''));
    $dbPass = (string) ($input['db_pass'] ?? '');

    $adminUser = trim((string) ($input['admin_user'] ?? ''));
    $adminPass = (string) ($input['admin_pass'] ?? '');
    $adminPass2 = (string) ($input['admin_pass_confirm'] ?? '');
    $requireHttps = isset($input['require_https']) && $input['require_https'] === '1';

    if ($dbHost === '' || $dbName === '' || $dbUser === '') {
        $messages[] = 'データベース接続情報をすべて入力してください。';
    }
    if ($adminUser === '') {
        $messages[] = '管理者ユーザー名を入力してください。';
    }
    if ($adminPass === '' || $adminPass2 === '') {
        $messages[] = '管理者パスワードを入力してください。';
    }
    if ($adminPass !== $adminPass2) {
        $messages[] = '管理者パスワードが一致しません。';
    }
    if (strlen($adminPass) < 12) {
        $messages[] = '管理者パスワードは12文字以上にしてください。';
    }

    if ($messages !== []) {
        return ['ok' => false, 'messages' => $messages];
    }

    $dbConfig = [
        'host' => $dbHost,
        'port' => $dbPort,
        'name' => $dbName,
        'user' => $dbUser,
        'pass' => $dbPass,
        'charset' => 'utf8mb4',
        'options' => [],
    ];

    try {
        $pdo = Database::getInstance($dbConfig, $logger);
        SchemaManager::migrate($pdo);
        $adminRepo = new AdminUserRepository($pdo);
        $adminRepo->create($adminUser, password_hash($adminPass, PASSWORD_DEFAULT));
    } catch (Throwable $e) {
        $logger->error('セットアップ中にエラーが発生しました', ['error' => $e->getMessage()]);
        return ['ok' => false, 'messages' => ['データベース初期化に失敗しました: ' . $e->getMessage()]];
    }

    $configContent = buildConfigFile($dbHost, $dbPort, $dbName, $dbUser, $dbPass, $requireHttps);
    $configPath = __DIR__ . '/config.php';
    if (file_put_contents($configPath, $configContent, LOCK_EX) === false) {
        return ['ok' => false, 'messages' => ['config.php の書き込みに失敗しました。パーミッションを確認してください。']];
    }

    return ['ok' => true, 'messages' => ['config.php を生成し、初期管理者を作成しました。']];
}

function handleAdminCreation(array $input, AdminUserRepository $repo, Logger $logger): array
{
    $messages = [];
    $adminUser = trim((string) ($input['admin_user'] ?? ''));
    $adminPass = (string) ($input['admin_pass'] ?? '');
    $adminPass2 = (string) ($input['admin_pass_confirm'] ?? '');

    if ($adminUser === '') {
        $messages[] = '管理者ユーザー名を入力してください。';
    }
    if ($adminPass === '' || $adminPass2 === '') {
        $messages[] = '管理者パスワードを入力してください。';
    }
    if ($adminPass !== $adminPass2) {
        $messages[] = '管理者パスワードが一致しません。';
    }
    if (strlen($adminPass) < 12) {
        $messages[] = '管理者パスワードは12文字以上にしてください。';
    }

    if ($repo->findByUsername($adminUser) !== null) {
        $messages[] = '既に同じユーザー名が存在します。別の名前を指定してください。';
    }

    if ($messages !== []) {
        return ['ok' => false, 'messages' => $messages];
    }

    try {
        $repo->create($adminUser, password_hash($adminPass, PASSWORD_DEFAULT));
        $logger->info('追加の管理者を作成しました', ['username' => $adminUser]);
        return ['ok' => true, 'messages' => ['管理者ユーザーを追加しました。']];
    } catch (Throwable $e) {
        $logger->error('管理者作成に失敗しました', ['error' => $e->getMessage()]);
        return ['ok' => false, 'messages' => ['管理者作成に失敗しました: ' . $e->getMessage()]];
    }
}

function buildConfigFile(string $host, int $port, string $name, string $user, string $pass, bool $requireHttps): string
{
    $hostExport = var_export($host, true);
    $nameExport = var_export($name, true);
    $userExport = var_export($user, true);
    $passExport = var_export($pass, true);
    $requireHttpsExport = $requireHttps ? 'true' : 'false';
    try {
        $redisKeySecret = bin2hex(random_bytes(32));
    } catch (Throwable $e) {
        $redisKeySecret = hash('sha256', uniqid('mediamtx-auth', true));
    }
    $redisKeySecretExport = var_export($redisKeySecret, true);

    return <<<PHP
<?php
declare(strict_types=1);

return [
    'db' => [
        'host' => {$hostExport},
        'port' => {$port},
        'name' => {$nameExport},
        'user' => {$userExport},
        'pass' => {$passExport},
        'charset' => 'utf8mb4',
        'options' => [
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
        ],
    ],
    'admin' => [
        'session_name' => 'mediamtx_admin',
        'csrf_token_name' => 'csrf_token',
        'require_https' => {$requireHttpsExport},
        'cookie_lifetime' => 7200,
        'otp_issuer' => 'MediaMTX Admin',
    ],
    'security' => [
        'allowed_admin_origins' => [],
        'content_security_policy' => "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;",
        'max_payload_bytes' => 102400,
    ],
    'redis' => [
        'enabled' => false,
        'host' => '127.0.0.1',
        'port' => 6379,
        'timeout' => 0.2,
        'database' => 0,
        'username' => '',
        'password' => '',
        'prefix' => 'mediamtx_auth:',
        'auth_cache_ttl' => 10,
        'key_secret' => {$redisKeySecretExport},
    ],
    'logging' => [
        'level' => 'error',
    ],
];
PHP;
}

function h(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

?><!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nyan Streaming Auth Server セットアップ</title>
    <link rel="stylesheet" href="public/assets/admin.css">
</head>
<body>
    <main class="app-main container" style="padding: 32px 0;">
        <h1>Nyan Streaming Auth Server 初期セットアップ</h1>

        <?php if ($messages !== []): ?>
            <div class="alert alert-success">
                <ul>
                    <?php foreach ($messages as $message): ?>
                        <li><?= h($message) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if ($errors !== []): ?>
            <div class="alert alert-error">
                <ul>
                    <?php foreach ($errors as $message): ?>
                        <li><?= h($message) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if (!$configExists): ?>
            <section class="card" style="max-width: 720px;">
                <h2>1. config.php を作成する</h2>
                <p>レンタルサーバーの MariaDB 接続情報と初期管理者を入力してください。設定ファイルとデータベースを初期化します。</p>
                <form method="post" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="<?= h($csrfToken) ?>">
                    <input type="hidden" name="action" value="write_config">
                    <div class="form-grid two-columns">
                        <div>
                            <label for="db_host">DB ホスト</label>
                            <input type="text" id="db_host" name="db_host" value="<?= h($_POST['db_host'] ?? 'localhost') ?>" required>
                        </div>
                        <div>
                            <label for="db_port">DB ポート</label>
                            <input type="text" id="db_port" name="db_port" value="<?= h($_POST['db_port'] ?? '3306') ?>" required>
                        </div>
                        <div>
                            <label for="db_name">DB 名</label>
                            <input type="text" id="db_name" name="db_name" value="<?= h($_POST['db_name'] ?? '') ?>" required>
                        </div>
                        <div>
                            <label for="db_user">DB ユーザー</label>
                            <input type="text" id="db_user" name="db_user" value="<?= h($_POST['db_user'] ?? '') ?>" required>
                        </div>
                        <div>
                            <label for="db_pass">DB パスワード</label>
                            <input type="password" id="db_pass" name="db_pass" value="<?= h($_POST['db_pass'] ?? '') ?>">
                        </div>
                    </div>

                    <h3 style="margin-top:24px;">初期管理者アカウント</h3>
                    <div class="form-grid two-columns">
                        <div>
                            <label for="admin_user">ユーザー名</label>
                            <input type="text" id="admin_user" name="admin_user" value="<?= h($_POST['admin_user'] ?? 'admin') ?>" required>
                        </div>
                        <div>
                            <label for="admin_pass">パスワード</label>
                            <input type="password" id="admin_pass" name="admin_pass" required>
                        </div>
                        <div>
                            <label for="admin_pass_confirm">パスワード確認</label>
                            <input type="password" id="admin_pass_confirm" name="admin_pass_confirm" required>
                        </div>
                    </div>

                    <div class="checkbox" style="margin-top:16px;">
                        <input type="checkbox" id="require_https" name="require_https" value="1" <?= isset($_POST['require_https']) && $_POST['require_https'] === '1' ? 'checked' : '' ?>>
                        <label for="require_https" style="margin:0;">管理画面へのアクセスを HTTPS のみに制限する</label>
                    </div>

                    <div class="actions" style="margin-top:24px;">
                        <button type="submit" class="button">config.php を生成する</button>
                    </div>
                </form>
            </section>
        <?php else: ?>
            <section class="card" style="max-width: 720px;">
                <h2>セットアップステータス</h2>
                <ul>
                    <li>config.php: 作成済み</li>
                    <li>DB 接続: <?= $db instanceof PDO ? '成功' : '未接続' ?></li>
                    <li>管理者アカウント数: <?= $adminCount !== null ? (int) $adminCount : '不明' ?></li>
                    <li>setup.php 利用状態: <?= $setupLocked ? 'ロック済み' : '管理者追加可能' ?></li>
                </ul>
                <p>管理者ダッシュボード: <a href="public/admin/login.php">public/admin/login.php</a></p>
            </section>
            <?php if ($setupLocked): ?>
                <section class="card" style="max-width: 720px;">
                    <h2>setup.php はロックされています</h2>
                    <p>初期セットアップが完了したため、このスクリプトからの追加操作は無効化されています。</p>
                    <p>セキュリティを強化するため、サーバーから <code>setup.php</code> を削除するか、.htaccess や Web サーバー設定でアクセスを制限してください。</p>
                    <p>追加の管理者作成や OTP 設定は管理者ダッシュボードから行ってください。</p>
                </section>
            <?php else: ?>
                <section class="card" style="max-width: 720px;">
                    <h2>追加の管理者を作成</h2>
                    <p>管理者アカウントが未作成の場合は、ここから作成できます。</p>
                    <form method="post" autocomplete="off">
                        <input type="hidden" name="csrf_token" value="<?= h($csrfToken) ?>">
                        <input type="hidden" name="action" value="create_admin">
                        <div class="form-grid two-columns">
                            <div>
                                <label for="admin_user">ユーザー名</label>
                                <input type="text" id="admin_user" name="admin_user" required>
                            </div>
                            <div>
                                <label for="admin_pass">パスワード</label>
                                <input type="password" id="admin_pass" name="admin_pass" required>
                            </div>
                            <div>
                                <label for="admin_pass_confirm">パスワード確認</label>
                                <input type="password" id="admin_pass_confirm" name="admin_pass_confirm" required>
                            </div>
                        </div>
                        <div class="actions" style="margin-top:24px;">
                            <button type="submit" class="button">管理者を追加する</button>
                        </div>
                    </form>
                </section>
            <?php endif; ?>
        <?php endif; ?>
    </main>
</body>
</html>
