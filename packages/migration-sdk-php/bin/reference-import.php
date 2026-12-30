<?php

declare(strict_types=1);

/**
 * Runnable PHP reference importer.
 * Usage: php bin/reference-import.php --bundle=path.mvb [--target=panel.sqlite]
 *          [--mode=merge|replace] [--dry-run] [--confirm-replace] [--confirmation=REPLACE]
 * Passphrase is read from MENVORA_BUNDLE_PASSPHRASE (or --passphrase-env=NAME).
 */

require __DIR__ . '/../autoload.php';

use Menvora\Migration\Crypto;
use Menvora\Migration\MigrationException;
use Menvora\Migration\ReferenceImporter;

/** @return array<string, mixed> */
function parseCliArgs(array $argv): array
{
    $boolean = ['dry-run' => true, 'confirm-replace' => true];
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

function failCli(MigrationException $exception): never
{
    $payload = [
        'ok' => false,
        'error' => $exception->getMessage(),
        'code' => $exception->errorCode,
    ];
    if ($exception->report !== null) {
        $payload['report'] = $exception->report;
    }
    fwrite(STDOUT, json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n");
    exit(1);
}

try {
    $args = parseCliArgs($argv);
    $bundlePath = isset($args['bundle']) && is_string($args['bundle']) ? $args['bundle'] : null;
    if ($bundlePath === null) {
        throw new MigrationException('invalid_argument', 'Usage: reference-import.php --bundle=<path> [--target=<sqlite>] [--mode=merge|replace] [--dry-run]');
    }
    $passEnv = isset($args['passphrase-env']) && is_string($args['passphrase-env']) ? $args['passphrase-env'] : 'MENVORA_BUNDLE_PASSPHRASE';
    $passphrase = getenv($passEnv);
    if (!is_string($passphrase) || $passphrase === '') {
        throw new MigrationException('invalid_argument', 'Passphrase environment variable ' . $passEnv . ' is not set');
    }
    $bundleBytes = file_get_contents($bundlePath);
    if ($bundleBytes === false) {
        throw new MigrationException('invalid_argument', 'Bundle file is unavailable');
    }
    $bundle = Crypto::decryptBundle($bundleBytes, $passphrase);
    $mode = isset($args['mode']) && is_string($args['mode']) ? $args['mode'] : 'merge';
    $targetPath = isset($args['target']) && is_string($args['target']) ? $args['target'] : null;
    $dryRun = isset($args['dry-run']);
    $options = [
        'confirmReplace' => isset($args['confirm-replace']),
        'confirmation' => isset($args['confirmation']) && is_string($args['confirmation']) ? $args['confirmation'] : null,
    ];
    if (isset($args['now']) && is_string($args['now'])) {
        $options['now'] = $args['now'];
    }
    if ($dryRun) {
        if ($targetPath === null) {
            $report = ReferenceImporter::dryRun($bundle, null, $mode, $options);
            $summary = null;
        } elseif (!file_exists($targetPath)) {
            $report = ReferenceImporter::dryRun($bundle, null, $mode, $options);
            $summary = null;
        } else {
            $pdo = new PDO('sqlite:' . $targetPath);
            $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $report = ReferenceImporter::dryRun($bundle, $pdo, $mode, $options);
            $summary = ReferenceImporter::summary($pdo);
        }
        echo json_encode(['ok' => true, 'report' => $report, 'summary' => $summary, 'applied' => false, 'target' => $targetPath], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n";
        exit(0);
    }
    if ($targetPath === null) {
        throw new MigrationException('invalid_argument', 'Usage: reference-import.php --bundle=<path> --target=<sqlite>');
    }
    $pdo = new PDO('sqlite:' . $targetPath);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $result = ReferenceImporter::import($bundle, $pdo, $mode, $options);
    echo json_encode([
        'ok' => true,
        'report' => $result['report'],
        'summary' => $result['summary'],
        'applied' => $result['applied'],
        'target' => $targetPath,
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n";
} catch (MigrationException $exception) {
    failCli($exception);
} catch (Throwable $exception) {
    failCli(new MigrationException('invalid_argument', 'Reference import failed'));
}
