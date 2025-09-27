<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Services\MediamtxAuthService;

$context = 'api';
$bootstrap = require __DIR__ . '/../bootstrap.php';
/** @var MediamtxAuth\Security\Security $security */
$security = $bootstrap['security'];
/** @var MediamtxAuth\Support\Logger $logger */
$logger = $bootstrap['logger'];
/** @var PDO $db */
$db = $bootstrap['db'];

$security->enforceRequestMethod('POST');

$contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
if ($contentType === '' || strpos($contentType, 'application/json') !== 0) {
    http_response_code(415);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'unsupported media type'], JSON_UNESCAPED_UNICODE);
    exit;
}

$input = file_get_contents('php://input');
if ($input === false) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'invalid body'], JSON_UNESCAPED_UNICODE);
    exit;
}

$payload = [];

try {
    $decoded = json_decode($input, true, 512, JSON_THROW_ON_ERROR);
    if (is_array($decoded)) {
        $payload = $decoded;
    }
} catch (\Throwable $e) {
    $logger->warn('MediaMTX 認証: JSON デコードエラー', ['error' => $e->getMessage()]);
}

if ($payload === []) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'invalid json'], JSON_UNESCAPED_UNICODE);
    exit;
}

$service = new MediamtxAuthService(
    new MediamtxUserRepository($db),
    new MediamtxAllowedIpRepository($db),
    new MediamtxPermissionRepository($db),
    $logger
);

try {
    $result = $service->authenticate($payload);
    http_response_code($result['status']);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => $result['ok'], 'message' => $result['message']], JSON_UNESCAPED_UNICODE);
} catch (\Throwable $e) {
    $logger->error('MediaMTX 認証処理で例外が発生しました。', ['error' => $e->getMessage()]);
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'internal error'], JSON_UNESCAPED_UNICODE);
}
