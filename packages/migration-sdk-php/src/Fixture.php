<?php

declare(strict_types=1);

namespace Menvora\Migration;

final class Fixture
{
    /**
     * @return array{manifest: array<string, mixed>, files: array<string, string>, assets: list<array<string, mixed>>}
     */
    public static function loadDirectory(string $dir): array
    {
        $manifestPath = rtrim($dir, '/') . '/manifest.json';
        $raw = file_get_contents($manifestPath);
        if ($raw === false) {
            throw new MigrationException('invalid_argument', 'Fixture manifest is unavailable');
        }
        $manifest = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($manifest)) {
            throw new MigrationException('invalid_argument', 'Fixture manifest is invalid');
        }
        $files = [];
        foreach (array_merge($manifest['entities'] ?? [], $manifest['assets'] ?? []) as $part) {
            $path = rtrim($dir, '/') . '/' . $part['file'];
            $bytes = file_get_contents($path);
            if ($bytes === false) {
                throw new MigrationException('invalid_argument', 'Fixture part is unavailable: ' . $part['file']);
            }
            $files[$part['file']] = $bytes;
        }
        $assets = [];
        foreach (($manifest['assets'] ?? []) as $asset) {
            $assets[] = [
                'id' => $asset['id'],
                'kind' => $asset['kind'],
                'file' => $asset['file'],
                'mime' => $asset['mime'],
            ];
        }
        return ['manifest' => $manifest, 'files' => $files, 'assets' => $assets];
    }

    /**
     * @param array<string, mixed> $options
     * @return array{bundle: string, manifest: array<string, mixed>}
     */
    public static function buildBundleFromDirectory(string $dir, string $passphrase, array $options = []): array
    {
        $fixture = self::loadDirectory($dir);
        $manifest = $fixture['manifest'];
        $input = [
            'migrationId' => $manifest['migrationId'],
            'createdAt' => $manifest['createdAt'],
            'source' => $manifest['source'],
            'metadata' => $manifest['metadata'],
            'files' => $fixture['files'],
            'assets' => $fixture['assets'],
            'passphrase' => $passphrase,
        ];
        if (isset($options['chunkSize'])) {
            $input['chunkSize'] = $options['chunkSize'];
        }
        if (isset($options['kdf'])) {
            $input['kdf'] = $options['kdf'];
        }
        if (isset($options['salt'])) {
            $input['salt'] = $options['salt'];
        }
        if (isset($options['ivGenerator'])) {
            $input['ivGenerator'] = $options['ivGenerator'];
        }
        return Crypto::encryptBundle($input);
    }
}
