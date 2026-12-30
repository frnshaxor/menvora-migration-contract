<?php

declare(strict_types=1);

/**
 * Builds a PHP-generated encrypted `.mvb` bundle from a plaintext fixture directory.
 * Usage: php bin/build-bundle.php --fixture-dir=<dir> --out=<bundle.mvb> [--fast-kdf] [--chunk-size=N]
 * Passphrase is read from MENVORA_BUNDLE_PASSPHRASE (or --passphrase-env=NAME).
 */

require __DIR__ . '/../autoload.php';

use Menvora\Migration\Fixture;
use Menvora\Migration\MigrationException;

/** @return array<string, mixed> */
function parseCliArgs(array $argv): array
{
    $boolean = ['fast-kdf' => true];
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
        } elseif (isset($boolean[$arg])) {
            $out[$arg] = true;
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
    $dir = isset($args['fixture-dir']) && is_string($args['fixture-dir']) ? $args['fixture-dir'] : null;
    $out = isset($args['out']) && is_string($args['out']) ? $args['out'] : null;
    if ($dir === null || $out === null) {
        throw new MigrationException('invalid_argument', 'Usage: build-bundle.php --fixture-dir=<dir> --out=<bundle.mvb>');
    }
    $passEnv = isset($args['passphrase-env']) && is_string($args['passphrase-env']) ? $args['passphrase-env'] : 'MENVORA_BUNDLE_PASSPHRASE';
    $passphrase = getenv($passEnv);
    if (!is_string($passphrase) || $passphrase === '') {
        throw new MigrationException('invalid_argument', 'Passphrase environment variable ' . $passEnv . ' is not set');
    }
    $options = [];
    if (isset($args['fast-kdf'])) {
        $options['kdf'] = ['memoryKiB' => 8192, 'timeCost' => 1, 'parallelism' => 1];
    }
    if (isset($args['chunk-size']) && is_string($args['chunk-size']) && ctype_digit($args['chunk-size'])) {
        $options['chunkSize'] = (int) $args['chunk-size'];
    }
    $result = Fixture::buildBundleFromDirectory($dir, $passphrase, $options);
    if (file_put_contents($out, $result['bundle']) === false) {
        throw new MigrationException('invalid_argument', 'Unable to write bundle output');
    }
    echo json_encode([
        'ok' => true,
        'out' => $out,
        'bytes' => strlen($result['bundle']),
        'migrationId' => $result['manifest']['migrationId'],
    ], JSON_UNESCAPED_SLASHES) . "\n";
} catch (MigrationException $exception) {
    fwrite(STDOUT, json_encode(['ok' => false, 'error' => $exception->getMessage(), 'code' => $exception->errorCode], JSON_UNESCAPED_SLASHES) . "\n");
    exit(1);
} catch (Throwable) {
    fwrite(STDOUT, json_encode(['ok' => false, 'error' => 'Build failed']) . "\n");
    exit(1);
}
