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
$authService->logout();

header('Location: login.php');
exit;
