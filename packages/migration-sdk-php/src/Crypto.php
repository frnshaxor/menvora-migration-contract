<?php

declare(strict_types=1);

namespace Menvora\Migration;

final class Crypto
{
    public const BUNDLE_MAGIC = 'MVBUNDL1';
    public const PAYLOAD_MAGIC = 'MVBPAYL1';
    public const SALT_BYTES = 16;
    public const IV_BYTES = 12;
    public const TAG_BYTES = 16;

    /** @param array<string, mixed> $kdf */
    public static function deriveKey(string $passphrase, array $kdf): string
    {
        if ($passphrase === '') {
            throw new MigrationException('invalid_argument', 'Owner passphrase is required');
        }
        if (($kdf['algorithm'] ?? null) !== 'argon2id') {
            throw new MigrationException('schema_invalid', 'Unsupported KDF algorithm');
        }
        $salt = is_string($kdf['salt'] ?? null) ? Manifest::base64UrlDecode($kdf['salt']) : false;
        if ($salt === false || strlen($salt) !== self::SALT_BYTES) {
            throw new MigrationException('schema_invalid', 'Invalid KDF salt length');
        }
        $memoryKiB = $kdf['memoryKiB'] ?? null;
        $timeCost = $kdf['timeCost'] ?? null;
        $parallelism = $kdf['parallelism'] ?? null;
        $keyLength = $kdf['keyLength'] ?? null;
        if (!is_int($memoryKiB) || !is_int($timeCost) || !is_int($parallelism) || $keyLength !== 32) {
            throw new MigrationException('schema_invalid', 'Invalid KDF parameters');
        }
        if ($parallelism !== 1) {
            throw new MigrationException(
                'invalid_argument',
                'This PHP SDK supports Argon2id parallelism=1 (the bundle default)',
            );
        }
        try {
            $key = sodium_crypto_pwhash(
                32,
                $passphrase,
                $salt,
                $timeCost,
                $memoryKiB * 1024,
                SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
            );
        } catch (\Throwable) {
            throw new MigrationException('invalid_argument', 'Bundle key derivation failed');
        }
        return $key;
    }

    public static function chunkAad(string $headerBytes, int $chunkIndex): string
    {
        return Entities::FORMAT_VERSION . "\0" . hash('sha256', $headerBytes, true) . pack('N', $chunkIndex & 0xffffffff);
    }

    /**
     * Decrypts, parses and fully validates a `.mvb` bundle. Fails closed without partial output.
     *
     * @return DecryptedBundle
     */
    public static function decryptBundle(string $bundle, string $passphrase): DecryptedBundle
    {
        if ($passphrase === '') {
            throw new MigrationException('invalid_argument', 'Owner passphrase is required');
        }
        $length = strlen($bundle);
        $magicLength = strlen(self::BUNDLE_MAGIC);
        if ($length < $magicLength + 4 || substr($bundle, 0, $magicLength) !== self::BUNDLE_MAGIC) {
            throw new MigrationException('invalid_bundle', 'Invalid migration bundle container');
        }
        $offset = $magicLength;
        $headerLength = self::readUint32($bundle, $offset);
        if ($headerLength === null || $headerLength === 0 || $offset + $headerLength > $length) {
            throw new MigrationException('invalid_bundle', 'Invalid migration bundle manifest header');
        }
        $headerBytes = substr($bundle, $offset, $headerLength);
        $offset += $headerLength;
        try {
            $rawManifest = json_decode($headerBytes, true, 512, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new MigrationException('invalid_bundle', 'Invalid migration bundle manifest header');
        }
        $manifestResult = Manifest::validate($rawManifest);
        if (!$manifestResult['ok']) {
            throw new MigrationException(
                $manifestResult['code'],
                $manifestResult['code'] === 'unsupported_format_version'
                    ? 'Unsupported migration bundle format version'
                    : 'Invalid migration bundle manifest: ' . implode('; ', array_slice($manifestResult['errors'], 0, 3)),
            );
        }
        $manifest = $manifestResult['manifest'];
        $key = self::deriveKey($passphrase, $manifest['encryption']['kdf']);
        try {
            $chunks = [];
            $chunkSize = $manifest['encryption']['chunkSize'];
            $remaining = $manifest['encryption']['plaintextBytes'];
            $chunkCount = $manifest['encryption']['chunkCount'];
            for ($index = 0; $index < $chunkCount; $index++) {
                $expectedLength = min($chunkSize, $remaining);
                if ($expectedLength <= 0) {
                    throw new MigrationException('decryption_failed', 'Bundle authentication failed');
                }
                if ($offset + 4 + self::IV_BYTES + self::TAG_BYTES > $length) {
                    throw new MigrationException('decryption_failed', 'Bundle authentication failed');
                }
                $ciphertextLength = self::readUint32($bundle, $offset);
                if ($ciphertextLength !== $expectedLength) {
                    throw new MigrationException('decryption_failed', 'Bundle authentication failed');
                }
                if ($offset + self::IV_BYTES + self::TAG_BYTES + $ciphertextLength > $length) {
                    throw new MigrationException('decryption_failed', 'Bundle authentication failed');
                }
                $iv = substr($bundle, $offset, self::IV_BYTES);
                $offset += self::IV_BYTES;
                $tag = substr($bundle, $offset, self::TAG_BYTES);
                $offset += self::TAG_BYTES;
                $ciphertext = substr($bundle, $offset, $ciphertextLength);
                $offset += $ciphertextLength;
                $aad = self::chunkAad($headerBytes, $index);
                $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
                if ($plaintext === false || strlen($plaintext) !== $expectedLength) {
                    throw new MigrationException('decryption_failed', 'Bundle authentication failed');
                }
                $chunks[] = $plaintext;
                $remaining -= $expectedLength;
            }
            if ($offset !== $length || $remaining !== 0) {
                throw new MigrationException('decryption_failed', 'Bundle authentication failed');
            }
            $files = self::unpackPayload(implode('', $chunks));
            $validated = self::validateBundle($manifest, $files);
            return new DecryptedBundle(
                $validated['manifest'],
                $validated['files'],
                $validated['tables'],
                $validated['assets'],
            );
        } finally {
            sodium_memzero($key);
        }
    }

    /**
     * Builds a manifest from actual part bytes. Entity order is canonical; assets sort by file path.
     *
     * @param array<string, mixed> $input
     * @param array<string, string> $files
     * @param list<array<string, mixed>> $assets
     * @param array<string, mixed> $encryption
     * @return array<string, mixed>
     */
    public static function buildManifest(array $input, array $files, array $assets, array $encryption): array
    {
        $expectedPaths = [];
        foreach (Entities::TABLES as $table) {
            $expectedPaths[Entities::tablePartPath($table)] = true;
        }
        usort($assets, static fn (array $a, array $b): int => strcmp((string) $a['file'], (string) $b['file']));
        foreach ($assets as $asset) {
            $expectedPaths[$asset['file']] = true;
        }
        foreach (array_keys($files) as $path) {
            if (!isset($expectedPaths[$path])) {
                throw new MigrationException('invalid_argument', 'Unexpected bundle part');
            }
        }
        $entities = [];
        $rowCounts = [];
        foreach (Entities::TABLES as $table) {
            $file = Entities::tablePartPath($table);
            if (!array_key_exists($file, $files)) {
                throw new MigrationException('invalid_argument', 'Missing bundle part');
            }
            $bytes = $files[$file];
            $rows = self::parseJsonlRows($bytes, $file);
            $entities[] = [
                'name' => $table,
                'file' => $file,
                'rowCount' => count($rows),
                'byteSize' => strlen($bytes),
                'sha256' => hash('sha256', $bytes),
            ];
            $rowCounts[$table] = count($rows);
        }
        $assetOut = [];
        $checksumParts = [];
        foreach ($entities as $entity) {
            $checksumParts[] = $files[$entity['file']];
        }
        foreach ($assets as $asset) {
            $file = (string) $asset['file'];
            if (!isset($files[$file])) {
                throw new MigrationException('invalid_argument', 'Missing bundle part');
            }
            $bytes = $files[$file];
            $assetOut[] = [
                'id' => $asset['id'],
                'kind' => $asset['kind'],
                'file' => $file,
                'mime' => $asset['mime'],
                'byteSize' => strlen($bytes),
                'sha256' => hash('sha256', $bytes),
            ];
            $checksumParts[] = $bytes;
        }
        $hash = hash_init('sha256');
        foreach ($checksumParts as $part) {
            hash_update($hash, $part);
        }
        return [
            'formatVersion' => Entities::FORMAT_VERSION,
            'migrationId' => $input['migrationId'],
            'createdAt' => $input['createdAt'],
            'source' => $input['source'],
            'metadata' => $input['metadata'],
            'entities' => $entities,
            'assets' => $assetOut,
            'rowCounts' => $rowCounts,
            'checksum' => ['algorithm' => 'sha256', 'total' => hash_final($hash)],
            'encryption' => $encryption,
        ];
    }

    /**
     * @param array<string, mixed> $source
     * @param array<string, mixed> $metadata
     * @param array<string, mixed> $kdf
     * @return array<string, mixed>
     */
    public static function buildEncryptionMetadata(
        int $plaintextBytes,
        int $chunkSize,
        string $salt,
        array $kdf = [],
    ): array {
        $memoryKiB = $kdf['memoryKiB'] ?? Manifest::DEFAULT_KDF['memoryKiB'];
        $timeCost = $kdf['timeCost'] ?? Manifest::DEFAULT_KDF['timeCost'];
        $parallelism = $kdf['parallelism'] ?? Manifest::DEFAULT_KDF['parallelism'];
        return [
            'algorithm' => 'aes-256-gcm',
            'mode' => 'chunked-secretstream',
            'chunkSize' => $chunkSize,
            'chunkCount' => $plaintextBytes === 0 ? 0 : (int) ceil($plaintextBytes / $chunkSize),
            'plaintextBytes' => $plaintextBytes,
            'kdf' => [
                'algorithm' => 'argon2id',
                'salt' => Manifest::base64UrlEncode($salt),
                'memoryKiB' => $memoryKiB,
                'timeCost' => $timeCost,
                'parallelism' => $parallelism,
                'keyLength' => 32,
            ],
        ];
    }

    /**
     * Builds and encrypts a complete v1 bundle from entity/asset part bytes.
     *
     * @param array<string, mixed> $input
     * @return array{bundle: string, manifest: array<string, mixed>}
     */
    public static function encryptBundle(array $input): array
    {
        $passphrase = $input['passphrase'] ?? '';
        if (!is_string($passphrase) || $passphrase === '') {
            throw new MigrationException('invalid_argument', 'Owner passphrase is required');
        }
        $files = [];
        foreach (($input['files'] ?? []) as $path => $bytes) {
            if (!is_string($path) || $path === '' || str_contains($path, '..') || str_starts_with($path, '/') || str_contains($path, '\\')) {
                throw new MigrationException('invalid_argument', 'Invalid bundle part path');
            }
            if (!is_string($bytes)) {
                throw new MigrationException('invalid_argument', 'Bundle part must be bytes or text');
            }
            $files[$path] = $bytes;
        }
        $assets = [];
        foreach (($input['assets'] ?? []) as $asset) {
            if (!is_array($asset) || !isset($asset['id'], $asset['kind'], $asset['file'], $asset['mime'])) {
                throw new MigrationException('invalid_argument', 'Invalid asset descriptor');
            }
            $assets[] = $asset;
        }
        $chunkSize = $input['chunkSize'] ?? Manifest::DEFAULT_CHUNK_SIZE;
        if (!is_int($chunkSize) || $chunkSize < Manifest::MIN_CHUNK_SIZE || $chunkSize > Manifest::MAX_CHUNK_SIZE) {
            throw new MigrationException('invalid_argument', 'Invalid chunk size');
        }
        $salt = $input['salt'] ?? random_bytes(self::SALT_BYTES);
        if (!is_string($salt) || strlen($salt) !== self::SALT_BYTES) {
            throw new MigrationException('invalid_argument', 'KDF salt must be 16 bytes');
        }
        $kdf = is_array($input['kdf'] ?? null) ? $input['kdf'] : [];
        $provisional = self::buildManifest(
            $input,
            $files,
            $assets,
            self::buildEncryptionMetadata(0, $chunkSize, $salt, $kdf),
        );
        $payload = self::packManifestParts($provisional, $files);
        $manifest = self::buildManifest(
            $input,
            $files,
            $assets,
            self::buildEncryptionMetadata(strlen($payload), $chunkSize, $salt, $kdf),
        );
        $validated = Manifest::validate($manifest);
        if (!$validated['ok']) {
            throw new MigrationException($validated['code'], 'Invalid migration bundle manifest: ' . implode('; ', array_slice($validated['errors'], 0, 3)));
        }
        self::validateBundle($manifest, $files);
        $headerBytes = Manifest::canonicalJson($manifest);
        $key = self::deriveKey($passphrase, $manifest['encryption']['kdf']);
        $ivGenerator = $input['ivGenerator'] ?? null;
        try {
            $frames = [];
            $chunkCount = $manifest['encryption']['chunkCount'];
            for ($index = 0; $index < $chunkCount; $index++) {
                $start = $index * $chunkSize;
                $plaintextChunk = substr($payload, $start, $chunkSize);
                $iv = is_callable($ivGenerator) ? $ivGenerator($index) : random_bytes(self::IV_BYTES);
                if (!is_string($iv) || strlen($iv) !== self::IV_BYTES) {
                    throw new MigrationException('invalid_argument', 'Chunk IV must be 12 bytes');
                }
                $tag = '';
                $aad = self::chunkAad($headerBytes, $index);
                $ciphertext = openssl_encrypt(
                    $plaintextChunk,
                    'aes-256-gcm',
                    $key,
                    OPENSSL_RAW_DATA,
                    $iv,
                    $tag,
                    $aad,
                    self::TAG_BYTES,
                );
                if ($ciphertext === false || strlen($tag) !== self::TAG_BYTES) {
                    throw new MigrationException('invalid_argument', 'Bundle sealing failed');
                }
                $frames[] = pack('N', strlen($ciphertext)) . $iv . $tag . $ciphertext;
            }
            $bundle = self::BUNDLE_MAGIC . pack('N', strlen($headerBytes)) . $headerBytes . implode('', $frames);
            return ['bundle' => $bundle, 'manifest' => $manifest];
        } finally {
            sodium_memzero($key);
        }
    }

    /**
     * @param list<array{path: string, bytes: string}> $parts
     */
    public static function packPayload(array $parts): string
    {
        $out = self::PAYLOAD_MAGIC;
        $seen = [];
        foreach ($parts as $part) {
            $path = $part['path'];
            if ($path === '' || str_contains($path, '..') || str_contains($path, '\\') || isset($seen[$path])) {
                throw new MigrationException('invalid_argument', 'Invalid payload part path');
            }
            $seen[$path] = true;
            $out .= pack('N', strlen($path)) . pack('J', strlen($part['bytes'])) . $path . $part['bytes'];
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $manifest
     * @param array<string, string> $files
     */
    public static function packManifestParts(array $manifest, array $files): string
    {
        $parts = [];
        foreach ($manifest['entities'] as $entity) {
            if (!isset($files[$entity['file']])) {
                throw new MigrationException('invalid_payload', 'Missing bundle part');
            }
            $parts[] = ['path' => $entity['file'], 'bytes' => $files[$entity['file']]];
        }
        foreach ($manifest['assets'] as $asset) {
            if (!isset($files[$asset['file']])) {
                throw new MigrationException('invalid_payload', 'Missing bundle part');
            }
            $parts[] = ['path' => $asset['file'], 'bytes' => $files[$asset['file']]];
        }
        return self::packPayload($parts);
    }

    /** @return array<string, string> */
    public static function unpackPayload(string $payload): array
    {
        if (strlen($payload) < 8 || substr($payload, 0, 8) !== self::PAYLOAD_MAGIC) {
            throw new MigrationException('invalid_payload', 'Invalid bundle payload header');
        }
        $offset = 8;
        $length = strlen($payload);
        $out = [];
        while ($offset < $length) {
            if ($offset + 12 > $length) {
                throw new MigrationException('invalid_payload', 'Truncated bundle payload part header');
            }
            $pathLength = unpack('N', substr($payload, $offset, 4))[1];
            $offset += 4;
            $sizeParts = unpack('Nhi/Nlo', substr($payload, $offset, 8));
            $offset += 8;
            if ($pathLength === 0 || $pathLength > 0xffff || $offset + $pathLength > $length) {
                throw new MigrationException('invalid_payload', 'Invalid bundle payload part path');
            }
            $path = substr($payload, $offset, $pathLength);
            $offset += $pathLength;
            if ($path === '' || str_contains($path, '..') || str_starts_with($path, '/') || str_contains($path, '\\')) {
                throw new MigrationException('invalid_payload', 'Invalid bundle payload part path');
            }
            if (isset($out[$path])) {
                throw new MigrationException('invalid_payload', 'Duplicate bundle payload part');
            }
            if ($sizeParts['hi'] !== 0 || $sizeParts['lo'] > $length - $offset) {
                throw new MigrationException('invalid_payload', 'Truncated bundle payload part content');
            }
            $contentLength = $sizeParts['lo'];
            $out[$path] = substr($payload, $offset, $contentLength);
            $offset += $contentLength;
        }
        return $out;
    }

    /** @return list<array<string, mixed>> */
    public static function parseJsonlRows(string $raw, string $label = 'table'): array
    {
        if ($raw === '') {
            return [];
        }
        $lines = explode("\n", $raw);
        if (count($lines) > 0 && end($lines) === '') {
            array_pop($lines);
        }
        $rows = [];
        foreach ($lines as $index => $line) {
            if ($line === '') {
                throw new MigrationException('invalid_payload', $label . ': blank line at line ' . ($index + 1));
            }
            $trimmed = ltrim($line);
            if ($trimmed === '' || $trimmed[0] !== '{') {
                throw new MigrationException('invalid_payload', $label . ': line ' . ($index + 1) . ' must be a JSON object');
            }
            try {
                $parsed = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
            } catch (\Throwable) {
                throw new MigrationException('invalid_payload', $label . ': invalid JSON at line ' . ($index + 1));
            }
            if (!is_array($parsed) || (array_is_list($parsed) && $parsed !== [])) {
                throw new MigrationException('invalid_payload', $label . ': line ' . ($index + 1) . ' must be a JSON object');
            }
            $rows[] = $parsed;
        }
        return $rows;
    }

    /**
     * Pure semantic validation of manifest + parts: exact part set, sizes/hashes, total checksum,
     * JSONL row counts, asset magic, and ledger invariants.
     *
     * @param array<string, mixed> $rawManifest
     * @param array<string, string> $files
     * @return array{manifest: array<string, mixed>, files: array<string, string>, tables: array<string, list<array<string, mixed>>>, assets: array<string, string>}
     */
    public static function validateBundle(array $rawManifest, array $files): array
    {
        $manifestResult = Manifest::validate($rawManifest);
        if (!$manifestResult['ok']) {
            throw new MigrationException($manifestResult['code'], 'Invalid migration bundle manifest: ' . implode('; ', array_slice($manifestResult['errors'], 0, 3)));
        }
        $manifest = $manifestResult['manifest'];
        $expected = [];
        foreach ($manifest['entities'] as $entity) {
            $expected[] = ['path' => $entity['file'], 'byteSize' => $entity['byteSize'], 'sha256' => $entity['sha256']];
        }
        foreach ($manifest['assets'] as $asset) {
            $expected[] = ['path' => $asset['file'], 'byteSize' => $asset['byteSize'], 'sha256' => $asset['sha256']];
        }
        $expectedPaths = array_fill_keys(array_column($expected, 'path'), true);
        $errors = [];
        if (count($files) !== count($expectedPaths)) {
            $missing = [];
            $extra = [];
            foreach (array_keys($expectedPaths) as $path) {
                if (!array_key_exists($path, $files)) $missing[] = $path;
            }
            foreach (array_keys($files) as $path) {
                if (!isset($expectedPaths[$path])) $extra[] = $path;
            }
            if ($missing !== []) $errors[] = 'missing parts: ' . implode(', ', $missing);
            if ($extra !== []) $errors[] = 'unexpected parts: ' . implode(', ', $extra);
            throw new MigrationException('invalid_payload', 'Invalid migration bundle: ' . implode('; ', array_slice($errors, 0, 3)));
        }
        $normalizedFiles = [];
        $checksumParts = [];
        $checksumError = false;
        foreach ($expected as $part) {
            $bytes = $files[$part['path']];
            if (strlen($bytes) !== $part['byteSize'] || hash('sha256', $bytes) !== $part['sha256']) {
                $checksumError = true;
                $errors[] = $part['path'] . ': byteSize/sha256 mismatch';
            }
            $normalizedFiles[$part['path']] = $bytes;
            $checksumParts[] = $bytes;
        }
        if ($errors !== []) {
            throw new MigrationException($checksumError ? 'checksum_mismatch' : 'invalid_payload', 'Invalid migration bundle: ' . implode('; ', array_slice($errors, 0, 3)));
        }
        $hash = hash_init('sha256');
        foreach ($checksumParts as $part) {
            hash_update($hash, $part);
        }
        if (hash_final($hash) !== $manifest['checksum']['total']) {
            throw new MigrationException('checksum_mismatch', 'Invalid migration bundle: checksum.total mismatch');
        }
        $tables = [];
        foreach ($manifest['entities'] as $entity) {
            $bytes = $normalizedFiles[$entity['file']];
            $rows = self::parseJsonlRows($bytes, $entity['file']);
            if (count($rows) !== $entity['rowCount']) {
                $errors[] = $entity['file'] . ': rowCount mismatch';
            }
            $tables[$entity['name']] = $rows;
        }
        $assets = [];
        foreach ($manifest['assets'] as $asset) {
            $bytes = $normalizedFiles[$asset['file']];
            if (!self::checkAssetMagic($asset['mime'], $bytes)) {
                $errors[] = $asset['file'] . ': asset magic does not match declared mime';
            }
            $assets[$asset['id']] = $bytes;
        }
        if ($errors !== []) {
            throw new MigrationException('invalid_payload', 'Invalid migration bundle: ' . implode('; ', array_slice($errors, 0, 3)));
        }
        $invariantErrors = self::validateLedgerInvariants($tables);
        if ($invariantErrors !== []) {
            throw new MigrationException('invariant_violation', 'Invalid migration bundle: ' . implode('; ', array_slice($invariantErrors, 0, 3)));
        }
        return ['manifest' => $manifest, 'files' => $normalizedFiles, 'tables' => $tables, 'assets' => $assets];
    }

    /**
     * @param array<string, list<array<string, mixed>>> $tables
     * @return list<string>
     */
    public static function validateLedgerInvariants(array $tables): array
    {
        $errors = [];
        $wallets = [];
        foreach (($tables['member_wallets'] ?? []) as $i => $row) {
            $label = 'member_wallets[' . $i . ']';
            $memberId = $row['member_id'] ?? null;
            if (!is_string($memberId) || $memberId === '') {
                $errors[] = $label . ': missing member_id';
                continue;
            }
            if (isset($wallets[$memberId])) {
                $errors[] = $label . ': duplicate wallet for member';
                continue;
            }
            try {
                $available = Decimal::parse($row['available_balance'] ?? null);
                $reserved = Decimal::parse($row['reserved_balance'] ?? null);
                $version = Decimal::parse($row['version'] ?? null);
                if (Decimal::isNegative($available)) $errors[] = $label . ': available_balance must be non-negative';
                if (Decimal::isNegative($reserved)) $errors[] = $label . ': reserved_balance must be non-negative';
                if (Decimal::isNegative($version)) $errors[] = $label . ': version must be non-negative';
                $wallets[$memberId] = ['available' => $available, 'reserved' => $reserved, 'version' => $version];
            } catch (MigrationException $exception) {
                $errors[] = $label . ': ' . $exception->getMessage();
            }
        }
        $running = [];
        foreach (($tables['member_ledger_transactions'] ?? []) as $i => $row) {
            $label = 'member_ledger_transactions[' . $i . ']';
            $memberId = $row['member_id'] ?? null;
            if (!is_string($memberId) || !isset($wallets[$memberId])) {
                $errors[] = $label . ': member_id has no wallet';
                continue;
            }
            try {
                $amount = Decimal::parse($row['amount'] ?? null);
                $reservedDelta = Decimal::parse($row['reserved_delta'] ?? null);
                $balanceAfter = Decimal::parse($row['balance_after'] ?? null);
                $reservedAfter = Decimal::parse($row['reserved_after'] ?? null);
                $walletVersion = Decimal::parse($row['wallet_version'] ?? null);
                $state = $running[$memberId] ?? ['available' => '0', 'reserved' => '0', 'version' => '0'];
                $state['available'] = Decimal::add($state['available'], $amount);
                $state['reserved'] = Decimal::add($state['reserved'], $reservedDelta);
                $state['version'] = Decimal::add($state['version'], '1');
                $running[$memberId] = $state;
                if (Decimal::isNegative($state['available'])) $errors[] = $label . ': running available balance became negative';
                if (Decimal::isNegative($state['reserved'])) $errors[] = $label . ': running reserved balance became negative';
                if (Decimal::cmp($balanceAfter, $state['available']) !== 0) $errors[] = $label . ': balance_after mismatch';
                if (Decimal::cmp($reservedAfter, $state['reserved']) !== 0) $errors[] = $label . ': reserved_after mismatch';
                if (Decimal::cmp($walletVersion, $state['version']) !== 0) $errors[] = $label . ': wallet_version mismatch';
            } catch (MigrationException $exception) {
                $errors[] = $label . ': ' . $exception->getMessage();
            }
        }
        $walletIndex = 0;
        foreach ($wallets as $memberId => $wallet) {
            $state = $running[$memberId] ?? ['available' => '0', 'reserved' => '0', 'version' => '0'];
            if (Decimal::cmp($wallet['available'], $state['available']) !== 0) {
                $errors[] = 'member_wallets[' . $walletIndex . ']: available_balance does not equal ledger sum';
            }
            if (Decimal::cmp($wallet['reserved'], $state['reserved']) !== 0) {
                $errors[] = 'member_wallets[' . $walletIndex . ']: reserved_balance does not equal ledger reserved sum';
            }
            if (Decimal::cmp($wallet['version'], $state['version']) !== 0) {
                $errors[] = 'member_wallets[' . $walletIndex . ']: version does not equal ledger entry count';
            }
            $walletIndex++;
        }
        return $errors;
    }

    private static function checkAssetMagic(string $mime, string $bytes): bool
    {
        if ($mime === 'image/png') {
            return str_starts_with($bytes, "\x89PNG\r\n\x1a\n");
        }
        if ($mime === 'image/webp') {
            return strlen($bytes) >= 12 && substr($bytes, 0, 4) === 'RIFF' && substr($bytes, 8, 4) === 'WEBP';
        }
        return false;
    }

    private static function readUint32(string $buffer, int &$offset): ?int
    {
        if ($offset + 4 > strlen($buffer)) {
            return null;
        }
        $value = unpack('N', substr($buffer, $offset, 4))[1];
        $offset += 4;
        return $value;
    }
}
