<?php
declare(strict_types=1);

/**
 * @var string $pageTitle
 * @var string $content
 * @var array<int,string> $successMessages
 * @var array<int,string> $errorMessages
 * @var string|null $username
 * @var string|null $navActive
 */
?>
<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($pageTitle, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></title>
    <link rel="stylesheet" href="../assets/admin.css">
</head>
<body>
<?php $navActive = $navActive ?? ''; ?>
<header class="app-header">
    <div class="container">
        <h1><?= htmlspecialchars($pageTitle, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></h1>
        <?php if ($username !== null): ?>
            <div class="user-info">
                <span>ログイン中: <?= htmlspecialchars($username, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></span>
                <a class="button" href="logout.php" data-action="logout">ログアウト</a>
            </div>
        <?php endif; ?>
    </div>
</header>
<?php if ($username !== null): ?>
    <nav class="app-nav">
        <div class="container app-nav__inner">
            <a class="nav-link<?= $navActive === 'mediamtx' ? ' active' : '' ?>" href="index.php">MediaMTX ユーザー</a>
            <a class="nav-link<?= $navActive === 'admins' ? ' active' : '' ?>" href="admins.php">管理者アカウント</a>
            <a class="nav-link<?= $navActive === 'logs' ? ' active' : '' ?>" href="logs.php">認証ログ</a>
            <a class="nav-link<?= $navActive === 'redis' ? ' active' : '' ?>" href="redis.php">Redis 確認</a>
        </div>
    </nav>
<?php endif; ?>
<main class="app-main container">
    <?php if (!empty($successMessages)): ?>
        <div class="alert alert-success">
            <ul>
                <?php foreach ($successMessages as $message): ?>
                    <li><?= htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>
    <?php if (!empty($errorMessages)): ?>
        <div class="alert alert-error">
            <ul>
                <?php foreach ($errorMessages as $message): ?>
                    <li><?= htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>
    <?= $content ?>
</main>
<footer class="app-footer">
    <div class="container">
        <small>&copy; <?= date('Y') ?> KuronekoServer | Nyan Streaming Auth Beta Server</small>
    </div>
</footer>
<script src="../assets/admin.js" defer></script>
</body>
</html>
