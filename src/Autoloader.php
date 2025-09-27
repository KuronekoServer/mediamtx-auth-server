<?php
declare(strict_types=1);

namespace MediamtxAuth;

final class Autoloader
{
    private const PREFIX = 'MediamtxAuth\\';
    private const BASE_DIR = __DIR__ . DIRECTORY_SEPARATOR;

    public static function register(): void
    {
        spl_autoload_register([self::class, 'autoload']);
    }

    private static function autoload(string $class): void
    {
        if (strpos($class, self::PREFIX) !== 0) {
            return;
        }

        $relative = substr($class, strlen(self::PREFIX));
        $file = self::BASE_DIR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';

        if (is_file($file)) {
            require_once $file;
        }
    }
}
