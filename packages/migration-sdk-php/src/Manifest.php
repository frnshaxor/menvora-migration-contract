<?php

declare(strict_types=1);

namespace Menvora\Migration;

final class Manifest
{
    public const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';
    public const SHA256_RE = '/^[0-9a-f]{64}$/';
    public const ISO_RE = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/';
    public const SLUG_RE = '/^[a-z0-9][a-z0-9-]{2,29}$/';
    public const SALT_RE = '/^[A-Za-z0-9_-]{22}$/';
    public const MIN_CHUNK_SIZE = 1024;
    public const MAX_CHUNK_SIZE = 16777216;
    public const DEFAULT_CHUNK_SIZE = 1048576;
    public const MIN_KDF_MEMORY_KIB = 8192;
    public const MAX_KDF_MEMORY_KIB = 1048576;
    public const MAX_KDF_TIME_COST = 10;
    public const MAX_KDF_PARALLELISM = 4;
    public const DEFAULT_KDF = ['memoryKiB' => 65536, 'timeCost' => 3, 'parallelism' => 1];

    /** Deterministic JSON with recursively sorted object keys and no whitespace. */
    public static function canonicalJson(mixed $value): string
    {
        if ($value === null) {
            return 'null';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_int($value)) {
            return (string) $value;
        }
        if (is_float($value)) {
            if (!is_finite($value)) {
                throw new MigrationException('invalid_argument', 'Invalid number in manifest');
            }
            if (floor($value) === $value && abs($value) < 9007199254740992) {
                return (string) (int) $value;
            }
            return json_encode($value, JSON_THROW_ON_ERROR);
        }
        if (is_string($value)) {
            return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        }
        if (is_array($value)) {
            if (array_is_list($value)) {
                $items = [];
                foreach ($value as $item) {
                    $items[] = self::canonicalJson($item);
                }
                return '[' . implode(',', $items) . ']';
            }
            $keys = array_keys($value);
            sort($keys, SORT_STRING);
            $parts = [];
            foreach ($keys as $key) {
                $parts[] = self::canonicalJson((string) $key) . ':' . self::canonicalJson($value[$key]);
            }
            return '{' . implode(',', $parts) . '}';
        }
        throw new MigrationException('invalid_argument', 'Unsupported value in manifest');
    }

    public static function isObject(mixed $value): bool
    {
        return is_array($value) && ($value === [] || !array_is_list($value));
    }

    public static function isUuid(mixed $value): bool
    {
        return is_string($value) && preg_match(self::UUID_RE, $value) === 1;
    }

    public static function isSha256(mixed $value): bool
    {
        return is_string($value) && preg_match(self::SHA256_RE, $value) === 1;
    }

    public static function isIsoDate(mixed $value): bool
    {
        if (!is_string($value) || preg_match(self::ISO_RE, $value) !== 1) {
            return false;
        }
        try {
            new \DateTimeImmutable($value);
            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    public static function isNonNegativeInt(mixed $value): bool
    {
        return is_int($value) && $value >= 0;
    }

    public static function base64UrlDecode(string $value): string|false
    {
        if (preg_match('/^[A-Za-z0-9_-]+$/', $value) !== 1) {
            return false;
        }
        $padded = strtr($value, '-_', '+/');
        $remainder = strlen($padded) % 4;
        if ($remainder !== 0) {
            $padded .= str_repeat('=', 4 - $remainder);
        }
        return base64_decode($padded, true);
    }

    public static function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Validates the manifest with the published JSON Schema plus semantic invariants.
     *
     * @return array{ok: true, manifest: array<string, mixed>}|array{ok: false, code: string, errors: list<string>}
     */
    public static function validate(mixed $raw): array
    {
        if (!self::isObject($raw)) {
            return ['ok' => false, 'code' => 'schema_invalid', 'errors' => ['manifest: must be an object']];
        }
        if (($raw['formatVersion'] ?? null) !== Entities::FORMAT_VERSION) {
            if (isset($raw['formatVersion']) && is_string($raw['formatVersion'])) {
                return ['ok' => false, 'code' => 'unsupported_format_version', 'errors' => ['formatVersion: unsupported version']];
            }
            return ['ok' => false, 'code' => 'schema_invalid', 'errors' => ['formatVersion: missing or invalid']];
        }
        $schemaErrors = JsonSchemaValidator::validate($raw);
        if ($schemaErrors !== []) {
            return ['ok' => false, 'code' => 'schema_invalid', 'errors' => array_slice($schemaErrors, 0, 20)];
        }
        $errors = [];
        if (!self::isUuid($raw['migrationId'] ?? null)) {
            $errors[] = 'migrationId: must be a UUID';
        }
        if (!self::isIsoDate($raw['createdAt'] ?? null)) {
            $errors[] = 'createdAt: must be an ISO timestamp';
        }
        $source = $raw['source'] ?? null;
        if (!self::isObject($source)) {
            $errors[] = 'source: must be an object';
        } else {
            if (($source['app'] ?? '') === '' || !is_string($source['app'] ?? null)) $errors[] = 'source.app: must be a non-empty string';
            if (($source['appVersion'] ?? '') === '' || !is_string($source['appVersion'] ?? null)) $errors[] = 'source.appVersion: must be a non-empty string';
            if (($source['schemaVersion'] ?? '') === '' || !is_string($source['schemaVersion'] ?? null)) $errors[] = 'source.schemaVersion: must be a non-empty string';
            if (!self::isUuid($source['tenantId'] ?? null)) $errors[] = 'source.tenantId: must be a UUID';
            if (!is_string($source['tenantSlug'] ?? null) || preg_match(self::SLUG_RE, $source['tenantSlug']) !== 1) {
                $errors[] = 'source.tenantSlug: must be a valid slug';
            }
        }
        $metadata = $raw['metadata'] ?? null;
        if (!self::isObject($metadata)) {
            $errors[] = 'metadata: must be an object';
        } else {
            if (!in_array($metadata['sourcePanel'] ?? null, Entities::SOURCE_PANELS, true)) $errors[] = 'metadata.sourcePanel: invalid value';
            if (array_key_exists('sourceBaseUrl', $metadata) && (!is_string($metadata['sourceBaseUrl']) || $metadata['sourceBaseUrl'] === '')) {
                $errors[] = 'metadata.sourceBaseUrl: must be a non-empty string when present';
            }
            if (!is_string($metadata['primaryDomain'] ?? null) || $metadata['primaryDomain'] === '') $errors[] = 'metadata.primaryDomain: must be a non-empty string';
            $domains = $metadata['customDomains'] ?? null;
            if (!is_array($domains) || !array_is_list($domains)) {
                $errors[] = 'metadata.customDomains: must be an array';
            } else {
                $seenDomains = [];
                foreach ($domains as $i => $domain) {
                    if (!is_string($domain) || $domain === '' || str_contains($domain, '/') || str_contains($domain, '\\') || isset($seenDomains[$domain])) {
                        $errors[] = 'metadata.customDomains[' . $i . ']: must be a unique hostname';
                    } else {
                        $seenDomains[$domain] = true;
                    }
                }
            }
            if (!is_string($metadata['exportedBy'] ?? null) || $metadata['exportedBy'] === '') $errors[] = 'metadata.exportedBy: must be a non-empty string';
            if (!self::isIsoDate($metadata['exportedAt'] ?? null)) $errors[] = 'metadata.exportedAt: must be an ISO timestamp';
            if (array_key_exists('notes', $metadata) && !is_string($metadata['notes'])) $errors[] = 'metadata.notes: must be a string';
        }

        $entities = $raw['entities'] ?? null;
        $entityRowCounts = [];
        if (!is_array($entities) || !array_is_list($entities)) {
            $errors[] = 'entities: must be an array';
        } else {
            if (count($entities) !== count(Entities::TABLES)) {
                $errors[] = 'entities: must contain every v1 entity exactly once';
            }
            $seen = [];
            foreach ($entities as $i => $entry) {
                $label = 'entities[' . $i . ']';
                if (!self::isObject($entry)) {
                    $errors[] = $label . ': must be an object';
                    continue;
                }
                $name = $entry['name'] ?? null;
                if (!is_string($name) || !in_array($name, Entities::TABLES, true)) {
                    $errors[] = $label . '.name: unknown entity';
                    continue;
                }
                if (isset($seen[$name])) $errors[] = $label . '.name: duplicate entity';
                $seen[$name] = true;
                if (($entry['file'] ?? null) !== Entities::tablePartPath($name)) {
                    $errors[] = $label . '.file: must match the canonical table path';
                }
                if (!self::isNonNegativeInt($entry['rowCount'] ?? null)) {
                    $errors[] = $label . '.rowCount: must be a non-negative integer';
                } else {
                    $entityRowCounts[$name] = $entry['rowCount'];
                }
                if (!self::isNonNegativeInt($entry['byteSize'] ?? null)) $errors[] = $label . '.byteSize: must be a non-negative integer';
                if (!self::isSha256($entry['sha256'] ?? null)) $errors[] = $label . '.sha256: must be a lowercase SHA-256 hex digest';
            }
            foreach (Entities::TABLES as $table) {
                if (!isset($seen[$table])) $errors[] = 'entities: missing entity ' . $table;
            }
        }

        $assets = $raw['assets'] ?? null;
        if (!is_array($assets) || !array_is_list($assets)) {
            $errors[] = 'assets: must be an array';
        } else {
            $seenFiles = [];
            $seenIds = [];
            foreach ($assets as $i => $entry) {
                $label = 'assets[' . $i . ']';
                if (!self::isObject($entry)) {
                    $errors[] = $label . ': must be an object';
                    continue;
                }
                $id = $entry['id'] ?? null;
                if (!self::isUuid($id)) {
                    $errors[] = $label . '.id: must be a UUID';
                } elseif (isset($seenIds[strtolower($id)])) {
                    $errors[] = $label . '.id: duplicate asset id';
                } else {
                    $seenIds[strtolower($id)] = true;
                }
                if (!in_array($entry['kind'] ?? null, Entities::ASSET_KINDS, true)) $errors[] = $label . '.kind: invalid value';
                $file = $entry['file'] ?? null;
                if (!is_string($file) || preg_match('~^assets/[A-Za-z0-9._-]+$~', $file) !== 1 || str_contains($file, '..')) {
                    $errors[] = $label . '.file: invalid asset path';
                } elseif (isset($seenFiles[$file])) {
                    $errors[] = $label . '.file: duplicate asset path';
                } else {
                    $seenFiles[$file] = true;
                }
                if (!in_array($entry['mime'] ?? null, Entities::ASSET_MIMES, true)) $errors[] = $label . '.mime: invalid value';
                if (!self::isNonNegativeInt($entry['byteSize'] ?? null)) $errors[] = $label . '.byteSize: must be a non-negative integer';
                if (!self::isSha256($entry['sha256'] ?? null)) $errors[] = $label . '.sha256: must be a lowercase SHA-256 hex digest';
            }
        }

        $rowCounts = $raw['rowCounts'] ?? null;
        if (!self::isObject($rowCounts)) {
            $errors[] = 'rowCounts: must be an object';
        } else {
            if (count($rowCounts) !== count(Entities::TABLES)) {
                $errors[] = 'rowCounts: must contain every v1 entity exactly once';
            }
            foreach (Entities::TABLES as $table) {
                if (!array_key_exists($table, $rowCounts)) {
                    $errors[] = 'rowCounts: must contain every v1 entity exactly once';
                    continue;
                }
                $value = $rowCounts[$table];
                if (!self::isNonNegativeInt($value)) {
                    $errors[] = 'rowCounts.' . $table . ': must be a non-negative integer';
                } elseif (isset($entityRowCounts[$table]) && $entityRowCounts[$table] !== $value) {
                    $errors[] = 'rowCounts.' . $table . ': does not match entities rowCount';
                }
            }
        }

        $checksum = $raw['checksum'] ?? null;
        if (!self::isObject($checksum)) {
            $errors[] = 'checksum: must be an object';
        } else {
            if (($checksum['algorithm'] ?? null) !== 'sha256') $errors[] = 'checksum.algorithm: must be sha256';
            if (!self::isSha256($checksum['total'] ?? null)) $errors[] = 'checksum.total: must be a lowercase SHA-256 hex digest';
        }

        $encryption = $raw['encryption'] ?? null;
        if (!self::isObject($encryption)) {
            $errors[] = 'encryption: must be an object';
        } else {
            if (($encryption['algorithm'] ?? null) !== 'aes-256-gcm') $errors[] = 'encryption.algorithm: unsupported value';
            if (($encryption['mode'] ?? null) !== 'chunked-secretstream') $errors[] = 'encryption.mode: unsupported value';
            $chunkSize = $encryption['chunkSize'] ?? null;
            if (!is_int($chunkSize) || $chunkSize < self::MIN_CHUNK_SIZE || $chunkSize > self::MAX_CHUNK_SIZE) {
                $errors[] = 'encryption.chunkSize: out of range';
            }
            if (!self::isNonNegativeInt($encryption['plaintextBytes'] ?? null)) $errors[] = 'encryption.plaintextBytes: must be a non-negative integer';
            if (!self::isNonNegativeInt($encryption['chunkCount'] ?? null)) $errors[] = 'encryption.chunkCount: must be a non-negative integer';
            if (
                is_int($chunkSize) && $chunkSize >= self::MIN_CHUNK_SIZE && $chunkSize <= self::MAX_CHUNK_SIZE
                && self::isNonNegativeInt($encryption['plaintextBytes'] ?? null)
                && self::isNonNegativeInt($encryption['chunkCount'] ?? null)
            ) {
                $expected = $encryption['plaintextBytes'] === 0 ? 0 : (int) ceil($encryption['plaintextBytes'] / $chunkSize);
                if ($encryption['chunkCount'] !== $expected) {
                    $errors[] = 'encryption.chunkCount: inconsistent with plaintextBytes/chunkSize';
                }
            }
            $kdf = $encryption['kdf'] ?? null;
            if (!self::isObject($kdf)) {
                $errors[] = 'encryption.kdf: must be an object';
            } else {
                if (($kdf['algorithm'] ?? null) !== 'argon2id') $errors[] = 'encryption.kdf.algorithm: unsupported value';
                $salt = $kdf['salt'] ?? null;
                if (!is_string($salt) || preg_match(self::SALT_RE, $salt) !== 1) {
                    $errors[] = 'encryption.kdf.salt: must be base64url text';
                } else {
                    $decoded = self::base64UrlDecode($salt);
                    if ($decoded === false || strlen($decoded) !== 16 || self::base64UrlEncode($decoded) !== $salt) {
                        $errors[] = 'encryption.kdf.salt: must encode exactly 16 bytes as unpadded base64url';
                    }
                }
                $memory = $kdf['memoryKiB'] ?? null;
                if (!is_int($memory) || $memory < self::MIN_KDF_MEMORY_KIB || $memory > self::MAX_KDF_MEMORY_KIB) {
                    $errors[] = 'encryption.kdf.memoryKiB: out of range';
                }
                $time = $kdf['timeCost'] ?? null;
                if (!is_int($time) || $time < 1 || $time > self::MAX_KDF_TIME_COST) {
                    $errors[] = 'encryption.kdf.timeCost: out of range';
                }
                $parallelism = $kdf['parallelism'] ?? null;
                if (!is_int($parallelism) || $parallelism < 1 || $parallelism > self::MAX_KDF_PARALLELISM) {
                    $errors[] = 'encryption.kdf.parallelism: out of range';
                }
                if (($kdf['keyLength'] ?? null) !== 32) $errors[] = 'encryption.kdf.keyLength: must be 32';
            }
        }

        if ($errors !== []) {
            return ['ok' => false, 'code' => 'schema_invalid', 'errors' => array_slice($errors, 0, 20)];
        }
        return ['ok' => true, 'manifest' => $raw];
    }
}
