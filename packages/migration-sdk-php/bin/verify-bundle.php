<?php

declare(strict_types=1);

/**
 * Decrypts, validates and inspects a `.mvb` bundle without importing it.
 * Usage: php bin/verify-bundle.php --bundle=<path.mvb>
 * Passphrase is read from MENVORA_BUNDLE_PASSPHRASE (or --passphrase-env=NAME).
 */

require __DIR__ . '/../autoload.php';

use Menvora\Migration\Crypto;
use Menvora\Migration\MigrationException;

/** @return array<string, mixed> */
function parseCliArgs(array $argv): array
{
    $out = [];
    for ($i = 1; $i < count($argv); $i++) {
        $arg = $argv[$i];
        if (!str_starts_with($arg, '--')) {
            continue;
        }
        $arg = substr($arg, 2);
        if (str_contains($arg, '=')) {
            [$key, $value] = explode('=', $arg, 2);
            $out[$key] = $value;
        } elseif (isset($argv[$i + 1]) && !str_starts_with($argv[$i + 1], '--')) {
            $out[$arg] = $argv[++$i];
        } else {
            $out[$arg] = true;
        }
    }
    return $out;
}

try {
    $args = parseCliArgs($argv);
    $bundlePath = isset($args['bundle']) && is_string($args['bundle']) ? $args['bundle'] : null;
    if ($bundlePath === null) {
        throw new MigrationException('invalid_argument', 'Usage: verify-bundle.php --bundle=<path>');
    }
    $passEnv = isset($args['passphrase-env']) && is_string($args['passphrase-env']) ? $args['passphrase-env'] : 'MENVORA_BUNDLE_PASSPHRASE';
    $passphrase = getenv($passEnv);
    if (!is_string($passphrase) || $passphrase === '') {
        throw new MigrationException('invalid_argument', 'Passphrase environment variable ' . $passEnv . ' is not set');
    }
    $bytes = file_get_contents($bundlePath);
    if ($bytes === false) {
        throw new MigrationException('invalid_argument', 'Bundle file is unavailable');
    }
    $bundle = Crypto::decryptBundle($bytes, $passphrase);
    $counts = [];
    foreach ($bundle->tables() as $table => $rows) {
        $counts[$table] = count($rows);
    }
    echo json_encode([
        'ok' => true,
        'formatVersion' => $bundle->formatVersion(),
        'migrationId' => $bundle->migrationId(),
        'rowCounts' => $counts,
        'assets' => array_keys($bundle->assets()),
        'tables' => $bundle->tables(),
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
} catch (MigrationException $exception) {
    fwrite(STDOUT, json_encode(['ok' => false, 'error' => $exception->getMessage(), 'code' => $exception->errorCode], JSON_UNESCAPED_SLASHES) . "\n");
    exit(1);
} catch (Throwable) {
    fwrite(STDOUT, json_encode(['ok' => false, 'error' => 'Verify failed']) . "\n");
    exit(1);
}
