<?php
declare(strict_types=1);

use MediamtxAuth\Autoloader;
use MediamtxAuth\Database\Database;
use MediamtxAuth\Database\SchemaManager;
use MediamtxAuth\Security\Security;
use MediamtxAuth\Support\Logger;
use MediamtxAuth\Support\RedisAuthCache;

require __DIR__ . '/src/Autoloader.php';
Autoloader::register();

if (!isset($context)) {
    $context = 'web';
}

$configPath = __DIR__ . '/config.php';
if (!is_file($configPath)) {
    throw new RuntimeException('config.php が存在しません。config.example.php をコピーして設定してください。');
}

$config = require $configPath;
if (!is_array($config)) {
    throw new RuntimeException('config.php が配列を返していません。');
}

$logger = new Logger($config['logging']['level'] ?? 'error');

$security = new Security($config, (string) $context, $logger);
$security->applyHttpHeaders();
$security->runRequestGuards();

$db = Database::getInstance($config['db'], $logger);
if ($context !== 'api') {
    SchemaManager::migrate($db);
}

$authCache = RedisAuthCache::fromConfig($config, $logger);

return [
    'config' => $config,
    'db' => $db,
    'security' => $security,
    'logger' => $logger,
    'auth_cache' => $authCache,
];
