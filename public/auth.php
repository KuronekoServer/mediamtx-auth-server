<?php
declare(strict_types=1);

use MediamtxAuth\Repositories\AuthLogRepository;
use MediamtxAuth\Repositories\MediamtxAllowedIpRepository;
use MediamtxAuth\Repositories\MediamtxPermissionRepository;
use MediamtxAuth\Repositories\MediamtxPublishDeniedIpRepository;
use MediamtxAuth\Repositories\MediamtxUserRepository;
use MediamtxAuth\Services\MediamtxAuthService;

$context = 'api';
$bootstrap = require __DIR__ . '/../bootstrap.php';
/** @var MediamtxAuth\Security\Security $security */
$security = $bootstrap['security'];
/** @var MediamtxAuth\Support\Logger $logger */
$logger = $bootstrap['logger'];
/** @var MediamtxAuth\Support\RedisAuthCache $authCache */
$authCache = $bootstrap['auth_cache'];
/** @var PDO $db */
$db = $bootstrap['db'];

$authLogRepository = new AuthLogRepository($db);
$requestIp = (string) ($_SERVER['REMOTE_ADDR'] ?? '');

$security->enforceRequestMethod('POST');

$contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
if ($contentType === '' || strpos($contentType, 'application/json') !== 0) {
    $authLogRepository->record([
        'requested_username' => '',
        'resolved_username' => null,
        'action' => '',
        'path' => '',
        'ip_address' => $requestIp,
        'gateway_ip' => $requestIp,
        'status_code' => 415,
        'success' => false,
        'reason' => 'unsupported_media_type',
        'details' => array_filter([
            'content_type' => $contentType,
        ]),
    ]);
    http_response_code(415);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'unsupported media type'], JSON_UNESCAPED_UNICODE);
    exit;
}

$input = file_get_contents('php://input');
if ($input === false) {
    $authLogRepository->record([
        'requested_username' => '',
        'resolved_username' => null,
        'action' => '',
        'path' => '',
        'ip_address' => $requestIp,
        'gateway_ip' => $requestIp,
        'status_code' => 400,
        'success' => false,
        'reason' => 'invalid_body',
        'details' => null,
    ]);
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'invalid body'], JSON_UNESCAPED_UNICODE);
    exit;
}

$payload = [];
$decodeFailed = false;
$decodeErrorMessage = null;

try {
    $decoded = json_decode($input, true, 512, JSON_THROW_ON_ERROR);
    if (is_array($decoded)) {
        $payload = $decoded;
    }
} catch (\Throwable $e) {
    $logger->warn('MediaMTX 認証: JSON デコードエラー', ['error' => $e->getMessage()]);
    $decodeFailed = true;
    $decodeErrorMessage = $e->getMessage();
}

if ($payload === []) {
    $authLogRepository->record([
        'requested_username' => (string) ($payload['user'] ?? ''),
        'resolved_username' => null,
        'action' => (string) ($payload['action'] ?? ''),
        'path' => (string) ($payload['path'] ?? ''),
        'ip_address' => (string) ($payload['ip'] ?? $requestIp),
        'gateway_ip' => $requestIp,
        'status_code' => 400,
        'success' => false,
        'reason' => $decodeFailed ? 'invalid_json' : 'invalid_payload',
        'details' => array_filter([
            'decode_error' => $decodeFailed ? $decodeErrorMessage : null,
            'body_length' => strlen($input),
        ]),
    ]);
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'invalid json'], JSON_UNESCAPED_UNICODE);
    exit;
}

$service = new MediamtxAuthService(
    new MediamtxUserRepository($db),
    new MediamtxAllowedIpRepository($db),
    new MediamtxPermissionRepository($db),
    new MediamtxPublishDeniedIpRepository($db),
    $authLogRepository,
    $logger,
    $authCache
);

try {
    $result = $service->authenticate($payload, $requestIp);
    http_response_code($result['status']);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => $result['ok'], 'message' => $result['message']], JSON_UNESCAPED_UNICODE);
} catch (\Throwable $e) {
    $logger->error('MediaMTX 認証処理で例外が発生しました。', ['error' => $e->getMessage()]);
    $authLogRepository->record([
        'requested_username' => (string) ($payload['user'] ?? ''),
        'resolved_username' => null,
        'action' => (string) ($payload['action'] ?? ''),
        'path' => (string) ($payload['path'] ?? ''),
        'ip_address' => (string) ($payload['ip'] ?? $requestIp),
        'gateway_ip' => $requestIp,
        'status_code' => 500,
        'success' => false,
        'reason' => 'server_error',
        'details' => array_filter([
            'error' => $e->getMessage(),
        ]),
    ]);
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'message' => 'internal error'], JSON_UNESCAPED_UNICODE);
}
