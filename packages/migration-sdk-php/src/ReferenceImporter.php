<?php

declare(strict_types=1);

namespace Menvora\Migration;

/**
 * Runnable reference importer that maps a decrypted bundle into an example SQLite panel schema
 * (`example-php-panel/1`): one flat table per entity plus asset blobs and import metadata.
 * This is intentionally different from the nested JSON example schema in the TypeScript SDK.
 */
final class ReferenceImporter
{
    public const SCHEMA_VERSION = 'example-php-panel/1';
    private const PLATFORM_SUBDOMAIN_SUFFIX = '.menvorainterasia.com';
    private const PLAINTEXT_SECRET_FIELDS = ['totp_secret' => true, 'api_key' => true, 'secrets' => true, 'secret' => true];
    private const PROVIDERS = ['popayment' => true, 'midtrans' => true, 'qris_static' => true, 'menvora_gateway' => true, 'external' => true];
    private const SINGLETONS = ['tenant_settings' => true, 'tenant_branding' => true, 'referral_rules' => true, 'tenant_email_settings' => true];

    public static function initSchema(\PDO $pdo): void
    {
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $pdo->exec('CREATE TABLE IF NOT EXISTS p_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
        $pdo->exec('CREATE TABLE IF NOT EXISTS p_imports (
            migration_id TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            summary_json TEXT NOT NULL,
            report_json TEXT NOT NULL
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS p_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            migration_id TEXT NOT NULL,
            mode TEXT NOT NULL,
            created_at TEXT NOT NULL,
            payload TEXT NOT NULL
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS p_asset_blobs (asset_id TEXT PRIMARY KEY, content BLOB NOT NULL)');
        foreach (Entities::TABLES as $table) {
            $pdo->exec('CREATE TABLE IF NOT EXISTS p_' . $table . ' (row_key TEXT PRIMARY KEY, doc TEXT NOT NULL)');
        }
        $pdo->exec("INSERT OR IGNORE INTO p_meta (key, value) VALUES ('schema_version', '" . self::SCHEMA_VERSION . "')");
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public static function dryRun(DecryptedBundle $bundle, ?\PDO $pdo, string $mode = 'merge', array $options = []): array
    {
        if (!in_array($mode, ['merge', 'replace'], true)) {
            throw new MigrationException('invalid_argument', 'Import mode must be merge or replace');
        }
        $target = $pdo !== null ? self::loadTables($pdo) : self::emptyTables();
        $already = null;
        if ($pdo !== null && self::tableExists($pdo, 'p_imports')) {
            $stmt = $pdo->prepare('SELECT report_json FROM p_imports WHERE migration_id = ?');
            $stmt->execute([$bundle->migrationId()]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            if (is_array($row)) {
                $already = json_decode((string) $row['report_json'], true);
            }
        }
        if (is_array($already)) {
            $already['alreadyImported'] = true;
            $already['mode'] = $mode;
            return $already;
        }
        return self::plan($bundle, $target, $mode, $options)['report'];
    }

    /**
     * Applies merge/replace atomically inside a SQLite transaction.
     *
     * @param array<string, mixed> $options
     * @return array{report: array<string, mixed>, summary: array<string, mixed>, applied: bool}
     */
    public static function import(DecryptedBundle $bundle, \PDO $pdo, string $mode = 'merge', array $options = []): array
    {
        if (!in_array($mode, ['merge', 'replace'], true)) {
            throw new MigrationException('invalid_argument', 'Import mode must be merge or replace');
        }
        self::initSchema($pdo);
        $stmt = $pdo->prepare('SELECT report_json, summary_json FROM p_imports WHERE migration_id = ?');
        $stmt->execute([$bundle->migrationId()]);
        $existing = $stmt->fetch(\PDO::FETCH_ASSOC);
        if (is_array($existing)) {
            $report = json_decode((string) $existing['report_json'], true);
            $summary = json_decode((string) $existing['summary_json'], true);
            if (is_array($report)) {
                $report['alreadyImported'] = true;
                $report['mode'] = $mode;
            }
            return ['report' => is_array($report) ? $report : [], 'summary' => is_array($summary) ? $summary : [], 'applied' => false];
        }
        $target = self::loadTables($pdo);
        $plan = self::plan($bundle, $target, $mode, $options);
        $report = $plan['report'];
        if (!$report['ok']) {
            $exception = new MigrationException('import_conflict', (string) $report['summary']);
            $exception->report = $report;
            throw $exception;
        }
        if ($mode === 'replace' && ($options['confirmReplace'] ?? false) !== true && ($options['confirmation'] ?? null) !== 'REPLACE') {
            $exception = new MigrationException('replace_confirmation_required', 'Mode replace memerlukan konfirmasi tambahan');
            $exception->report = $report;
            throw $exception;
        }
        $tables = $plan['tables'];
        $now = (string) ($options['now'] ?? gmdate('Y-m-d\TH:i:s\Z'));
        $pdo->beginTransaction();
        try {
            if ($mode === 'replace') {
                $backupPayload = json_encode(['tables' => $target, 'created_at' => $now], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
                $stmt = $pdo->prepare('INSERT INTO p_backups (migration_id, mode, created_at, payload) VALUES (?, ?, ?, ?)');
                $stmt->execute([$bundle->migrationId(), $mode, $now, $backupPayload]);
            }
            foreach (Entities::TABLES as $table) {
                $pdo->exec('DELETE FROM p_' . $table);
                $insert = $pdo->prepare('INSERT INTO p_' . $table . ' (row_key, doc) VALUES (?, ?)');
                foreach (($tables[$table] ?? []) as $row) {
                    $insert->execute([self::rowKey($table, $row), json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)]);
                }
            }
            if ($mode === 'replace') {
                $pdo->exec('DELETE FROM p_asset_blobs');
            }
            $blobInsert = $pdo->prepare('INSERT OR REPLACE INTO p_asset_blobs (asset_id, content) VALUES (?, ?)');
            foreach ($bundle->manifest()['assets'] as $manifestAsset) {
                $mappedId = $plan['idMaps']['assets'][strtolower($manifestAsset['id'])] ?? strtolower($manifestAsset['id']);
                $bytes = $bundle->asset($manifestAsset['id']);
                if ($bytes !== null) {
                    $blobInsert->execute([$mappedId, $bytes]);
                }
            }
            $summary = self::summaryFromTables($tables, $pdo, $bundle->migrationId());
            $insertImport = $pdo->prepare('INSERT INTO p_imports (migration_id, mode, imported_at, summary_json, report_json) VALUES (?, ?, ?, ?, ?)');
            $insertImport->execute([
                $bundle->migrationId(),
                $mode,
                $now,
                json_encode($summary, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
                json_encode($report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
            ]);
            $meta = $pdo->prepare('INSERT OR REPLACE INTO p_meta (key, value) VALUES (?, ?)');
            $meta->execute(['migration_id', $bundle->migrationId()]);
            $pdo->commit();
            return ['report' => $report, 'summary' => $summary, 'applied' => true];
        } catch (\Throwable $exception) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            if ($exception instanceof MigrationException) {
                throw $exception;
            }
            throw new MigrationException('invalid_argument', 'Import failed and was rolled back');
        }
    }

    /** @return array<string, mixed> */
    public static function summary(\PDO $pdo): array
    {
        $migrationId = null;
        if (self::tableExists($pdo, 'p_meta')) {
            $stmt = $pdo->query("SELECT value FROM p_meta WHERE key = 'migration_id'");
            $value = $stmt->fetchColumn();
            if (is_string($value)) $migrationId = $value;
        }
        return self::summaryFromTables(self::loadTables($pdo), $pdo, $migrationId);
    }

    /** @return array<string, list<array<string, mixed>>> */
    private static function emptyTables(): array
    {
        $tables = [];
        foreach (Entities::TABLES as $table) {
            $tables[$table] = [];
        }
        return $tables;
    }

    /** @return array<string, list<array<string, mixed>>> */
    private static function loadTables(\PDO $pdo): array
    {
        $tables = self::emptyTables();
        foreach (Entities::TABLES as $table) {
            if (!self::tableExists($pdo, 'p_' . $table)) {
                continue;
            }
            $stmt = $pdo->query('SELECT doc FROM p_' . $table . ' ORDER BY row_key');
            foreach ($stmt->fetchAll(\PDO::FETCH_ASSOC) as $row) {
                $decoded = json_decode((string) $row['doc'], true);
                if (is_array($decoded)) {
                    $tables[$table][] = $decoded;
                }
            }
        }
        return $tables;
    }

    private static function tableExists(\PDO $pdo, string $table): bool
    {
        $stmt = $pdo->prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?");
        $stmt->execute([$table]);
        return $stmt->fetchColumn() !== false;
    }

    /** @param array<string, mixed> $row */
    private static function rowKey(string $table, array $row): string
    {
        if (isset(self::SINGLETONS[$table])) {
            return 'singleton';
        }
        $id = strtolower((string) ($row['id'] ?? ''));
        if (preg_match(Manifest::UUID_RE, $id) === 1) {
            return $id;
        }
        return hash('sha256', json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * @param array<string, list<array<string, mixed>>> $target
     * @param array<string, mixed> $options
     * @return array{report: array<string, mixed>, tables: array<string, list<array<string, mixed>>>, idMaps: array<string, array<string, string>>}
     */
    private static function plan(DecryptedBundle $bundle, array $target, string $mode, array $options): array
    {
        $manifest = $bundle->manifest();
        $conflicts = [];
        $add = static function (string $severity, string $code, string $message, array $extra = []) use (&$conflicts): void {
            $conflicts[] = array_merge(['severity' => $severity, 'code' => $code, 'message' => $message], $extra);
        };
        $block = static function (string $code, string $message, array $extra = []) use (&$add): void {
            $add('blocking', $code, $message, $extra);
        };
        $relinked = [];
        $relink = static function (string $table, string $sourceId, string $targetId, string $key, string $message) use (&$relinked, &$add): void {
            $relinked[$table] = ($relinked[$table] ?? 0) + 1;
            $add('warning', 'natural_key_relink', $message, ['table' => $table, 'key' => $key, 'sourceId' => $sourceId, 'targetId' => $targetId]);
        };
        $lower = static fn (mixed $value): string => strtolower($value === null || $value === '' ? '' : (string) $value);
        $str = static fn (mixed $value): string => $value === null ? '' : (string) $value;
        $uuid = static function (mixed $value): ?string {
            return is_string($value) && preg_match(Manifest::UUID_RE, $value) === 1 ? strtolower($value) : null;
        };
        $isPlatformSubdomain = static function (array $row): bool {
            return strtolower((string) ($row['kind'] ?? '')) === 'subdomain'
                && str_ends_with(strtolower((string) ($row['hostname'] ?? '')), self::PLATFORM_SUBDOMAIN_SUFFIX);
        };

        foreach (Entities::TABLES as $table) {
            $actual = count($bundle->table($table));
            if (($manifest['rowCounts'][$table] ?? -1) !== $actual) {
                $block('row_count_mismatch', 'Jumlah baris ' . $table . ' tidak cocok dengan manifest', ['table' => $table]);
            }
        }
        $owners = array_values(array_filter(
            $bundle->table('staff_users'),
            static fn (array $row): bool => ($row['role'] ?? '') === 'owner' && ($row['status'] ?? '') === 'active',
        ));
        if ($owners === []) {
            $block('owner_missing', 'Bundle tidak memiliki akun owner aktif', ['table' => 'staff_users']);
        }

        // Credential hash checks.
        foreach ($bundle->table('staff_users') as $row) {
            if (!is_string($row['password_hash'] ?? null) || preg_match('/^\$(argon2(id|i|d)|2[aby])\$/', $row['password_hash']) !== 1) {
                $block('credential_hash_incompatible', 'Hash password staf tidak dikenali', ['table' => 'staff_users', 'sourceId' => $uuid($row['id']) ?? '']);
            }
        }
        foreach ($bundle->table('member_users') as $row) {
            if (!is_string($row['password_hash'] ?? null) || preg_match('/^\$(argon2(id|i|d)|2[aby])\$/', $row['password_hash']) !== 1) {
                $block('credential_hash_incompatible', 'Hash password member tidak dikenali', ['table' => 'member_users', 'sourceId' => $uuid($row['id']) ?? '']);
            }
        }
        foreach ($bundle->table('member_api_keys') as $row) {
            if (!is_string($row['key_hash'] ?? null) || preg_match(Manifest::SHA256_RE, $row['key_hash']) !== 1
                || !is_string($row['prefix'] ?? null) || $row['prefix'] === '' || !is_string($row['key_suffix'] ?? null)) {
                $block('credential_hash_incompatible', 'Hash/prefix API key member tidak kompatibel', ['table' => 'member_api_keys', 'sourceId' => $uuid($row['id']) ?? '']);
            }
        }

        // Secret compatibility counts.
        $reencrypted = ['staffTotp' => 0, 'memberTotp' => 0, 'emailApiKey' => 0, 'paymentGateway' => 0, 'webhookSecret' => 0, 'centralCredential' => 0];
        $passthrough = ['staffTotp' => 0, 'memberTotp' => 0, 'emailApiKey' => 0, 'paymentGateway' => 0, 'webhookSecret' => 0, 'centralCredential' => 0];
        $secretBlocks = 0;
        foreach ($bundle->table('staff_users') as $row) {
            if (is_string($row['totp_secret'] ?? null) && $row['totp_secret'] !== '') {
                if (strlen($row['totp_secret']) < 8 || preg_match('/[\x00-\x1f\x7f]/', $row['totp_secret']) === 1) {
                    $block('secret_incompatible', 'Secret TOTP staf tidak kompatibel untuk dienkripsi ulang', ['table' => 'staff_users']);
                    $secretBlocks++;
                } else {
                    $reencrypted['staffTotp']++;
                }
            } elseif (is_string($row['totp_secret_enc'] ?? null) && $row['totp_secret_enc'] !== '') {
                $passthrough['staffTotp']++;
            } elseif (($row['totp_enabled'] ?? false) === true) {
                $block('secret_incompatible', 'Staf dengan 2FA aktif tidak memiliki secret TOTP', ['table' => 'staff_users']);
                $secretBlocks++;
            }
        }
        foreach ($bundle->table('member_users') as $row) {
            if (is_string($row['totp_secret'] ?? null) && $row['totp_secret'] !== '') {
                if (strlen($row['totp_secret']) < 8 || preg_match('/[\x00-\x1f\x7f]/', $row['totp_secret']) === 1) {
                    $block('secret_incompatible', 'Secret TOTP member tidak kompatibel untuk dienkripsi ulang', ['table' => 'member_users']);
                    $secretBlocks++;
                } else {
                    $reencrypted['memberTotp']++;
                }
            } elseif (is_string($row['totp_secret_enc'] ?? null) && $row['totp_secret_enc'] !== '') {
                $passthrough['memberTotp']++;
            } elseif (($row['totp_enabled'] ?? false) === true) {
                $block('secret_incompatible', 'Member dengan 2FA aktif tidak memiliki secret TOTP', ['table' => 'member_users']);
                $secretBlocks++;
            }
        }
        foreach ($bundle->table('tenant_email_settings') as $row) {
            if (is_string($row['api_key'] ?? null) && trim($row['api_key']) !== '') {
                $reencrypted['emailApiKey']++;
            } elseif (is_string($row['api_key_enc'] ?? null) && $row['api_key_enc'] !== '') {
                $passthrough['emailApiKey']++;
            } elseif (($row['enabled'] ?? false) === true) {
                $block('secret_incompatible', 'Pengaturan email aktif tidak memiliki API key', ['table' => 'tenant_email_settings']);
                $secretBlocks++;
            }
        }
        foreach ($bundle->table('tenant_payment_gateways') as $row) {
            $provider = $str($row['provider'] ?? null);
            if (!isset(self::PROVIDERS[$provider])) {
                $block('secret_incompatible', 'Provider payment gateway tidak dikenal', ['table' => 'tenant_payment_gateways']);
                $secretBlocks++;
                continue;
            }
            if (array_key_exists('secrets', $row) && $row['secrets'] !== null) {
                $valid = is_array($row['secrets']);
                if ($valid) {
                    foreach ($row['secrets'] as $value) {
                        if (!is_string($value)) {
                            $valid = false;
                            break;
                        }
                    }
                }
                if (!$valid) {
                    $block('secret_incompatible', 'Struktur secret payment gateway tidak kompatibel', ['table' => 'tenant_payment_gateways']);
                    $secretBlocks++;
                } else {
                    $reencrypted['paymentGateway']++;
                }
            } elseif (is_string($row['secret_enc'] ?? null) && $row['secret_enc'] !== '') {
                $passthrough['paymentGateway']++;
            } elseif (($row['enabled'] ?? false) === true && ($provider === 'midtrans' || $provider === 'popayment')) {
                $block('secret_incompatible', 'Payment gateway aktif tidak memiliki secret', ['table' => 'tenant_payment_gateways']);
                $secretBlocks++;
            }
        }
        foreach ($bundle->table('webhook_endpoints') as $row) {
            if (is_string($row['secret'] ?? null) && $row['secret'] !== '') $reencrypted['webhookSecret']++;
            elseif (is_string($row['secret_enc'] ?? null) && $row['secret_enc'] !== '') $passthrough['webhookSecret']++;
            else {
                $block('secret_incompatible', 'Endpoint webhook tidak memiliki secret', ['table' => 'webhook_endpoints']);
                $secretBlocks++;
            }
        }
        foreach ($bundle->table('reseller_credentials') as $row) {
            if (is_string($row['secret'] ?? null) && $row['secret'] !== '') $reencrypted['centralCredential']++;
            elseif (is_string($row['secret_enc'] ?? null) && $row['secret_enc'] !== '') $passthrough['centralCredential']++;
            else {
                $block('secret_incompatible', 'Kredensial pusat tidak memiliki secret', ['table' => 'reseller_credentials']);
                $secretBlocks++;
            }
        }
        $secretTotal = array_sum($reencrypted);

        // Foreign key checks.
        $ids = [];
        foreach (Entities::TABLES as $table) {
            $set = [];
            foreach ($bundle->table($table) as $row) {
                $id = $uuid($row['id'] ?? null);
                if ($id !== null) $set[$id] = true;
            }
            $ids[$table] = $set;
        }
        $checkFk = static function (string $table, array $row, string $field, string $parent, bool $nullable = false) use (&$block, $uuid, $ids): void {
            $value = $row[$field] ?? null;
            if ($value === null || $value === '') {
                if (!$nullable) $block('foreign_key_missing', 'Referensi ' . $field . ' wajib diisi', ['table' => $table, 'key' => $field, 'sourceId' => $uuid($row['id'] ?? null) ?? '']);
                return;
            }
            $id = $uuid($value);
            if ($id === null || !isset($ids[$parent][$id])) {
                $block('foreign_key_missing', 'Referensi ' . $field . ' tidak ditemukan di ' . $parent, ['table' => $table, 'key' => $field, 'sourceId' => $uuid($row['id'] ?? null) ?? '']);
            }
        };
        foreach ($bundle->table('member_users') as $row) $checkFk('member_users', $row, 'referred_by_member_id', 'member_users', true);
        foreach ($bundle->table('member_wallets') as $row) $checkFk('member_wallets', $row, 'member_id', 'member_users');
        foreach ($bundle->table('member_ledger_transactions') as $row) $checkFk('member_ledger_transactions', $row, 'member_id', 'member_users');
        foreach ($bundle->table('member_api_keys') as $row) $checkFk('member_api_keys', $row, 'member_id', 'member_users');
        foreach ($bundle->table('plan_purchases') as $row) {
            $checkFk('plan_purchases', $row, 'plan_id', 'plans');
            $checkFk('plan_purchases', $row, 'member_id', 'member_users');
        }
        foreach ($bundle->table('member_entitlements') as $row) {
            $checkFk('member_entitlements', $row, 'plan_id', 'plans');
            $checkFk('member_entitlements', $row, 'member_id', 'member_users');
        }
        foreach ($bundle->table('voucher_redemptions') as $row) {
            $checkFk('voucher_redemptions', $row, 'voucher_id', 'vouchers');
            $checkFk('voucher_redemptions', $row, 'member_id', 'member_users');
        }
        foreach ($bundle->table('referral_rewards') as $row) {
            $checkFk('referral_rewards', $row, 'referrer_member_id', 'member_users');
            $checkFk('referral_rewards', $row, 'referee_member_id', 'member_users');
        }
        foreach ($bundle->table('announcement_dismissals') as $row) {
            $checkFk('announcement_dismissals', $row, 'announcement_id', 'announcements');
            $checkFk('announcement_dismissals', $row, 'member_id', 'member_users');
        }
        foreach ($bundle->table('tenant_branding') as $row) {
            foreach (['logo_asset_id', 'favicon_asset_id', 'og_asset_id'] as $field) $checkFk('tenant_branding', $row, $field, 'assets', true);
        }
        foreach ($bundle->table('webhook_deliveries') as $row) $checkFk('webhook_deliveries', $row, 'endpoint_id', 'webhook_endpoints');
        foreach ($bundle->table('payment_transactions') as $row) $checkFk('payment_transactions', $row, 'member_id', 'member_users');
        foreach ($bundle->table('notifications') as $row) $checkFk('notifications', $row, 'member_id', 'member_users', true);
        foreach ($bundle->table('request_logs') as $row) {
            $checkFk('request_logs', $row, 'member_id', 'member_users', true);
            $checkFk('request_logs', $row, 'member_key_id', 'member_api_keys', true);
        }

        // Bundle natural-key uniqueness.
        $seenKeys = [];
        $uniq = static function (string $table, string $key, mixed $value) use (&$seenKeys, &$block, $lower): void {
            if ($value === null || $value === '') return;
            $composite = $table . ':' . $key . ':' . $lower($value);
            if (isset($seenKeys[$composite])) {
                $block('duplicate_natural_key', 'Natural key ganda di bundle pada ' . $table . '.' . $key, ['table' => $table, 'key' => $key]);
            } else {
                $seenKeys[$composite] = true;
            }
        };
        foreach ($bundle->table('staff_users') as $row) $uniq('staff_users', 'email', $row['email'] ?? null);
        foreach ($bundle->table('member_users') as $row) {
            $uniq('member_users', 'email', $row['email'] ?? null);
            $uniq('member_users', 'member_ref', $row['member_ref'] ?? null);
            $uniq('member_users', 'referral_code', $row['referral_code'] ?? null);
        }
        foreach ($bundle->table('member_api_keys') as $row) {
            $uniq('member_api_keys', 'prefix', $row['prefix'] ?? null);
            $uniq('member_api_keys', 'key_hash', $row['key_hash'] ?? null);
        }
        foreach ($bundle->table('model_aliases') as $row) $uniq('model_aliases', 'alias', $row['alias'] ?? null);
        foreach ($bundle->table('model_sell_prices') as $row) $uniq('model_sell_prices', 'model_public_id', $row['model_public_id'] ?? null);
        foreach ($bundle->table('plans') as $row) $uniq('plans', 'code', $row['code'] ?? null);
        foreach ($bundle->table('vouchers') as $row) $uniq('vouchers', 'code_hash', $row['code_hash'] ?? null);
        foreach ($bundle->table('announcements') as $row) $uniq('announcements', 'slug', $row['slug'] ?? null);
        foreach ($bundle->table('tenant_payment_gateways') as $row) $uniq('tenant_payment_gateways', 'provider', $row['provider'] ?? null);
        foreach ($bundle->table('reseller_credentials') as $row) $uniq('reseller_credentials', 'kind', $row['kind'] ?? null);
        foreach ($bundle->table('inbound_payment_webhooks') as $row) $uniq('inbound_payment_webhooks', 'gateway_event', $str($row['gateway'] ?? '') . ':' . $str($row['event_id'] ?? ''));
        foreach ($bundle->table('webhook_deliveries') as $row) $uniq('webhook_deliveries', 'endpoint_idempotency', $lower($row['endpoint_id'] ?? '') . ':' . $str($row['idempotency_key'] ?? ''));
        $customDomains = array_values(array_filter($bundle->table('tenant_domains'), static fn (array $row): bool => !$isPlatformSubdomain($row)));
        $hosts = [];
        $primaries = 0;
        foreach ($customDomains as $row) {
            $host = $lower($row['hostname'] ?? '');
            if (isset($hosts[$host])) {
                $block('duplicate_natural_key', 'Hostname domain ganda di bundle', ['table' => 'tenant_domains', 'key' => 'hostname']);
            }
            $hosts[$host] = true;
            if (($row['is_primary'] ?? false) === true) $primaries++;
        }
        if ($primaries > 1) $block('multiple_primary_domains', 'Bundle memiliki lebih dari satu domain utama', ['table' => 'tenant_domains']);
        foreach (Entities::SINGLETON_TABLES as $table) {
            if (count($bundle->table($table)) > 1) {
                $block('duplicate_singleton_row', 'Tabel ' . $table . ' hanya boleh berisi satu baris', ['table' => $table]);
            }
        }

        // Asset checks.
        $manifestAssets = [];
        foreach ($manifest['assets'] as $asset) $manifestAssets[strtolower($asset['id'])] = $asset;
        $assetRows = [];
        foreach ($manifest['assets'] as $asset) {
            $bytes = $bundle->asset($asset['id']);
            if ($bytes === null) {
                $block('asset_missing', 'Berkas aset tidak ditemukan di payload bundle', ['table' => 'assets', 'sourceId' => strtolower($asset['id'])]);
            } elseif (hash('sha256', $bytes) !== $asset['sha256'] || strlen($bytes) !== $asset['byteSize']) {
                $block('asset_checksum_mismatch', 'Checksum atau ukuran aset tidak cocok', ['table' => 'assets', 'sourceId' => strtolower($asset['id'])]);
            }
        }
        foreach ($bundle->table('assets') as $row) {
            $id = $uuid($row['id'] ?? null);
            if ($id === null) {
                $block('invalid_row_id', 'Baris aset tidak memiliki id yang valid', ['table' => 'assets']);
                continue;
            }
            $assetRows[$id] = true;
            $manifestAsset = $manifestAssets[$id] ?? null;
            $bytes = $bundle->asset((string) $row['id']);
            if ($manifestAsset === null || $bytes === null) {
                $block('asset_missing', 'Aset tidak memiliki berkas di payload bundle', ['table' => 'assets', 'sourceId' => $id]);
                continue;
            }
            $digest = hash('sha256', $bytes);
            if ($lower($row['sha256'] ?? '') !== $digest || $manifestAsset['sha256'] !== $digest
                || (string) ($row['byte_size'] ?? '') !== (string) strlen($bytes) || ($row['mime'] ?? '') !== $manifestAsset['mime']) {
                $block('asset_checksum_mismatch', 'Checksum/ukuran/mime aset tidak cocok', ['table' => 'assets', 'sourceId' => $id]);
            }
        }
        foreach (array_keys($manifestAssets) as $id) {
            if (!isset($assetRows[$id])) {
                $block('asset_row_missing', 'Manifest aset tidak memiliki baris di tabel assets', ['table' => 'assets', 'sourceId' => $id]);
            }
        }

        $skippedPlatformDomains = 0;
        foreach ($bundle->table('tenant_domains') as $row) {
            if ($isPlatformSubdomain($row)) $skippedPlatformDomains++;
        }
        if ($skippedPlatformDomains > 0) {
            $add('warning', 'platform_subdomain_skipped', 'Subdomain platform tidak diaktifkan sebagai domain panel tujuan', ['table' => 'tenant_domains', 'key' => 'kind']);
        }
        if ($mode === 'replace' && ($options['confirmReplace'] ?? false) !== true && ($options['confirmation'] ?? null) !== 'REPLACE') {
            $add('warning', 'replace_requires_confirmation', 'Mode replace memerlukan konfirmasi tambahan (confirmReplace/REPLACE)', ['table' => 'import']);
        }

        $idMaps = [];
        foreach (Entities::TABLES as $table) $idMaps[$table] = [];
        $mapId = static function (string $table, mixed $value) use (&$idMaps, $lower): mixed {
            if ($value === null || $value === '') return $value;
            $key = $lower($value);
            return $idMaps[$table][$key] ?? $value;
        };
        $indexById = static function (array $rows): array {
            $map = [];
            foreach ($rows as $row) {
                $id = strtolower((string) ($row['id'] ?? ''));
                if ($id !== '') $map[$id] = $row;
            }
            return $map;
        };
        $t = [];
        foreach (Entities::TABLES as $table) $t[$table] = $target[$table] ?? [];
        $targetStaff = $indexById($t['staff_users']);
        $targetMembers = $indexById($t['member_users']);
        $targetAliases = $indexById($t['model_aliases']);
        $targetSellPrices = $indexById($t['model_sell_prices']);
        $targetPlans = $indexById($t['plans']);
        $targetPurchases = $indexById($t['plan_purchases']);
        $targetEntitlements = $indexById($t['member_entitlements']);
        $targetVouchers = $indexById($t['vouchers']);
        $targetRedemptions = $indexById($t['voucher_redemptions']);
        $targetRewards = $indexById($t['referral_rewards']);
        $targetAnnouncements = $indexById($t['announcements']);
        $targetDismissals = $indexById($t['announcement_dismissals']);
        $targetAssets = $indexById($t['assets']);
        $targetDomains = $indexById($t['tenant_domains']);
        $targetDeliveries = $indexById($t['webhook_deliveries']);
        $targetInbound = $indexById($t['inbound_payment_webhooks']);
        $targetGateways = $indexById($t['tenant_payment_gateways']);
        $targetPayments = $indexById($t['payment_transactions']);
        $targetCredentials = $indexById($t['reseller_credentials']);
        $targetRequests = $indexById($t['request_logs']);

        $groupBy = static function (array $rows, callable $keyFn): array {
            $out = [];
            foreach ($rows as $row) {
                $key = $keyFn($row);
                if ($key !== '') $out[$key][] = $row;
            }
            return $out;
        };
        $targetMembersByEmail = $groupBy($t['member_users'], static fn (array $r): string => $lower($r['email'] ?? ''));
        $targetMembersByRef = $groupBy($t['member_users'], static fn (array $r): string => (string) ($r['member_ref'] ?? ''));
        $targetMembersByReferral = $groupBy($t['member_users'], static fn (array $r): string => (string) ($r['referral_code'] ?? ''));
        $targetStaffByEmail = $groupBy($t['staff_users'], static fn (array $r): string => $lower($r['email'] ?? ''));

        // ID remapping in dependency order (merge only; replace keeps source IDs).
        foreach ($bundle->table('staff_users') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $existing = $targetStaff[$sourceId] ?? null;
                $byEmail = array_values(array_filter($targetStaffByEmail[$lower($row['email'] ?? '')] ?? [], static fn (array $c): bool => strtolower((string) ($c['id'] ?? '')) !== $sourceId));
                if ($existing !== null) {
                    if ($byEmail !== []) {
                        $block('staff_email_conflict', 'Email staf bentrok dengan akun target lain', ['table' => 'staff_users', 'key' => 'email', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $byEmail[0]['id'])]);
                    }
                } elseif (count($byEmail) > 1) {
                    $block('natural_key_ambiguous', 'Email staf cocok dengan lebih dari satu akun target', ['table' => 'staff_users', 'key' => 'email', 'sourceId' => $sourceId]);
                } elseif (count($byEmail) === 1) {
                    $mapped = strtolower((string) $byEmail[0]['id']);
                    $relink('staff_users', $sourceId, $mapped, 'email', 'Email staf cocok; akun target diarahkan ulang');
                }
            }
            $idMaps['staff_users'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('member_users') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $email = $lower($row['email'] ?? '');
                $ref = (string) ($row['member_ref'] ?? '');
                $referral = (string) ($row['referral_code'] ?? '');
                $candidates = [];
                foreach (array_merge($targetMembersByEmail[$email] ?? [], $ref !== '' ? ($targetMembersByRef[$ref] ?? []) : [], $referral !== '' ? ($targetMembersByReferral[$referral] ?? []) : []) as $candidate) {
                    $id = strtolower((string) ($candidate['id'] ?? ''));
                    if ($id !== $sourceId) $candidates[$id] = $candidate;
                }
                $existing = $targetMembers[$sourceId] ?? null;
                if ($existing !== null) {
                    if ($candidates !== []) {
                        $block('member_natural_key_conflict', 'Identitas member bentrok dengan member target lain', ['table' => 'member_users', 'key' => 'email/member_ref/referral_code', 'sourceId' => $sourceId, 'targetId' => array_key_first($candidates)]);
                    }
                } elseif (count($candidates) > 1) {
                    $block('natural_key_ambiguous', 'Member cocok dengan lebih dari satu akun target', ['table' => 'member_users', 'key' => 'email/member_ref/referral_code', 'sourceId' => $sourceId]);
                } elseif (count($candidates) === 1) {
                    $mapped = array_key_first($candidates);
                    $relink('member_users', $sourceId, $mapped, 'email/member_ref/referral_code', 'Member cocok; akun target diarahkan ulang');
                }
            }
            $idMaps['member_users'][$sourceId] = $mapped;
        }
        $mappedMemberOwners = [];
        foreach ($bundle->table('member_users') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $idMaps['member_users'][$sourceId] ?? $sourceId;
            if (isset($mappedMemberOwners[$mapped]) && $mappedMemberOwners[$mapped] !== $sourceId) {
                $block('member_mapping_collision', 'Dua member bundle dipetakan ke member target yang sama', ['table' => 'member_users', 'sourceId' => $sourceId, 'targetId' => $mapped]);
            }
            $mappedMemberOwners[$mapped] = $sourceId;
        }
        foreach ($bundle->table('member_wallets') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $targetWallet = null;
                foreach ($t['member_wallets'] as $candidate) {
                    if ($lower($candidate['member_id'] ?? '') === $mappedMember) {
                        $targetWallet = $candidate;
                        break;
                    }
                }
                if ($targetWallet !== null) {
                    $mapped = strtolower((string) $targetWallet['id']);
                    if ($mapped !== $sourceId) $relink('member_wallets', $sourceId, $mapped, 'member_id', 'Wallet member digabung ke wallet target');
                }
            }
            $idMaps['member_wallets'][$sourceId] = $mapped;
        }
        $targetApiKeys = [];
        foreach ($t['member_api_keys'] as $keyRow) $targetApiKeys[strtolower((string) ($keyRow['id'] ?? ''))] = $keyRow;
        foreach ($bundle->table('member_api_keys') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $keyHash = $lower($row['key_hash'] ?? '');
                $prefix = (string) ($row['prefix'] ?? '');
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $candidates = [];
                foreach ($t['member_api_keys'] as $candidate) {
                    $id = strtolower((string) ($candidate['id'] ?? ''));
                    if ($id !== $sourceId && ($lower($candidate['key_hash'] ?? '') === $keyHash || (string) ($candidate['prefix'] ?? '') === $prefix)) {
                        $candidates[] = $candidate;
                    }
                }
                $existing = $targetApiKeys[$sourceId] ?? null;
                if ($existing !== null) {
                    if ($candidates !== []) {
                        $block('api_key_conflict', 'API key bentrok dengan key target lain', ['table' => 'member_api_keys', 'key' => 'prefix/key_hash', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    }
                } elseif (count($candidates) > 1) {
                    $block('natural_key_ambiguous', 'API key cocok dengan lebih dari satu key target', ['table' => 'member_api_keys', 'key' => 'prefix/key_hash', 'sourceId' => $sourceId]);
                } elseif (count($candidates) === 1) {
                    $candidate = $candidates[0];
                    if ($lower($candidate['key_hash'] ?? '') !== $keyHash || (string) ($candidate['prefix'] ?? '') !== $prefix || $lower($candidate['member_id'] ?? '') !== $mappedMember) {
                        $block('api_key_conflict', 'Prefix API key bentrok dengan konfigurasi key target berbeda', ['table' => 'member_api_keys', 'key' => 'prefix/key_hash', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('member_api_keys', $sourceId, $mapped, 'prefix/key_hash', 'API key cocok; key target diarahkan ulang');
                    }
                }
            }
            $idMaps['member_api_keys'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('model_aliases') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $alias = $lower($row['alias'] ?? '');
                $candidates = array_values(array_filter($t['model_aliases'], static fn (array $item): bool => $lower($item['alias'] ?? '') === $alias && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    $candidate = $candidates[0];
                    if (isset($targetAliases[$sourceId])) {
                        $block('alias_conflict', 'Alias bentrok dengan alias target lain', ['table' => 'model_aliases', 'key' => 'alias', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } elseif ((string) ($candidate['target_public_model_id'] ?? '') !== (string) ($row['target_public_model_id'] ?? '')) {
                        $block('alias_target_conflict', 'Alias sama dengan target model berbeda di panel tujuan', ['table' => 'model_aliases', 'key' => 'alias', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('model_aliases', $sourceId, $mapped, 'alias', 'Alias cocok dengan target model sama; diarahkan ulang');
                    }
                }
            }
            $idMaps['model_aliases'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('model_sell_prices') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['model_sell_prices'], static fn (array $item): bool => (string) ($item['model_public_id'] ?? '') === (string) ($row['model_public_id'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetSellPrices[$sourceId])) {
                        $block('sell_price_conflict', 'Harga jual model bentrok dengan baris target lain', ['table' => 'model_sell_prices', 'key' => 'model_public_id', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('model_sell_prices', $sourceId, $mapped, 'model_public_id', 'Harga jual model cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['model_sell_prices'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('plans') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['plans'], static fn (array $item): bool => (string) ($item['code'] ?? '') === (string) ($row['code'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetPlans[$sourceId])) {
                        $block('plan_code_conflict', 'Kode plan bentrok dengan plan target lain', ['table' => 'plans', 'key' => 'code', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('plans', $sourceId, $mapped, 'code', 'Kode plan cocok; plan target diarahkan ulang');
                    }
                }
            }
            $idMaps['plans'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('plan_purchases') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge' && !empty($row['idempotency_key'])) {
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $candidates = array_values(array_filter($t['plan_purchases'], static fn (array $item): bool => $lower($item['member_id'] ?? '') === $mappedMember && (string) ($item['idempotency_key'] ?? '') === (string) $row['idempotency_key'] && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    $candidate = $candidates[0];
                    if (isset($targetPurchases[$sourceId])) {
                        $block('plan_purchase_conflict', 'Pembelian plan bentrok dengan baris target lain', ['table' => 'plan_purchases', 'key' => 'member_idempotency', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } elseif ($lower($candidate['plan_id'] ?? '') !== $lower($mapId('plans', $row['plan_id'] ?? null)) || (string) ($candidate['price_idr_mikro_sen'] ?? '') !== (string) ($row['price_idr_mikro_sen'] ?? '')) {
                        $block('plan_purchase_conflict', 'Pembelian plan dengan idempotency sama memiliki konfigurasi berbeda', ['table' => 'plan_purchases', 'key' => 'member_idempotency', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('plan_purchases', $sourceId, $mapped, 'member_idempotency', 'Pembelian plan cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['plan_purchases'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('member_entitlements') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $candidates = array_values(array_filter($t['member_entitlements'], static fn (array $item): bool => $lower($item['member_id'] ?? '') === $mappedMember && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetEntitlements[$sourceId])) {
                        $block('entitlement_conflict', 'Entitlement member bentrok dengan baris target lain', ['table' => 'member_entitlements', 'key' => 'member_id', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('member_entitlements', $sourceId, $mapped, 'member_id', 'Entitlement member cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['member_entitlements'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('vouchers') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $codeHash = $lower($row['code_hash'] ?? '');
                $candidates = array_values(array_filter($t['vouchers'], static fn (array $item): bool => $lower($item['code_hash'] ?? '') === $codeHash && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    $candidate = $candidates[0];
                    $sameConfig = ($candidate['type'] ?? '') === ($row['type'] ?? '')
                        && (string) ($candidate['amount'] ?? '') === (string) ($row['amount'] ?? '')
                        && (string) ($candidate['bonus_amount'] ?? '') === (string) ($row['bonus_amount'] ?? '')
                        && (string) ($candidate['max_redemptions'] ?? '') === (string) ($row['max_redemptions'] ?? '')
                        && (string) ($candidate['per_member_limit'] ?? '') === (string) ($row['per_member_limit'] ?? '')
                        && (string) ($candidate['expires_at'] ?? '') === (string) ($row['expires_at'] ?? '');
                    if (isset($targetVouchers[$sourceId])) {
                        $block('voucher_conflict', 'Voucher bentrok dengan voucher target lain', ['table' => 'vouchers', 'key' => 'code_hash', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } elseif (!$sameConfig) {
                        $block('voucher_config_conflict', 'Voucher dengan kode sama memiliki konfigurasi berbeda di panel tujuan', ['table' => 'vouchers', 'key' => 'code_hash', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('vouchers', $sourceId, $mapped, 'code_hash', 'Voucher cocok; voucher target diarahkan ulang');
                    }
                }
            }
            $idMaps['vouchers'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('voucher_redemptions') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge' && !empty($row['idempotency_key'])) {
                $mappedVoucher = $lower($mapId('vouchers', $row['voucher_id'] ?? null));
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $candidates = array_values(array_filter($t['voucher_redemptions'], static fn (array $item): bool => $lower($item['voucher_id'] ?? '') === $mappedVoucher && $lower($item['member_id'] ?? '') === $mappedMember && (string) ($item['idempotency_key'] ?? '') === (string) $row['idempotency_key'] && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetRedemptions[$sourceId])) {
                        $block('voucher_redemption_conflict', 'Penukaran voucher bentrok dengan baris target lain', ['table' => 'voucher_redemptions', 'key' => 'voucher_member_idempotency', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('voucher_redemptions', $sourceId, $mapped, 'voucher_member_idempotency', 'Penukaran voucher cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['voucher_redemptions'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('referral_rewards') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge' && ($row['trigger_type'] ?? '') === 'first_topup') {
                $mappedReferee = $lower($mapId('member_users', $row['referee_member_id'] ?? null));
                $mappedReferrer = $lower($mapId('member_users', $row['referrer_member_id'] ?? null));
                $candidates = array_values(array_filter($t['referral_rewards'], static fn (array $item): bool => $lower($item['referee_member_id'] ?? '') === $mappedReferee && ($item['trigger_type'] ?? '') === 'first_topup' && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    $candidate = $candidates[0];
                    if (isset($targetRewards[$sourceId])) {
                        $block('referral_reward_conflict', 'Reward referral bentrok dengan baris target lain', ['table' => 'referral_rewards', 'key' => 'referee_first_topup', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } elseif ($lower($candidate['referrer_member_id'] ?? '') !== $mappedReferrer || (string) ($candidate['amount'] ?? '') !== (string) ($row['amount'] ?? '')) {
                        $block('referral_reward_conflict', 'Reward referral first_topup memiliki konfigurasi berbeda', ['table' => 'referral_rewards', 'key' => 'referee_first_topup', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('referral_rewards', $sourceId, $mapped, 'referee_first_topup', 'Reward referral cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['referral_rewards'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('announcements') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['announcements'], static fn (array $item): bool => (string) ($item['slug'] ?? '') === (string) ($row['slug'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetAnnouncements[$sourceId])) {
                        $block('announcement_slug_conflict', 'Slug pengumuman bentrok dengan baris target lain', ['table' => 'announcements', 'key' => 'slug', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('announcements', $sourceId, $mapped, 'slug', 'Slug pengumuman cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['announcements'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('announcement_dismissals') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $mappedAnnouncement = $lower($mapId('announcements', $row['announcement_id'] ?? null));
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                foreach ($t['announcement_dismissals'] as $candidate) {
                    if ($lower($candidate['announcement_id'] ?? '') === $mappedAnnouncement && $lower($candidate['member_id'] ?? '') === $mappedMember && strtolower((string) ($candidate['id'] ?? '')) !== $sourceId) {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('announcement_dismissals', $sourceId, $mapped, 'announcement_member', 'Dismissal pengumuman cocok; diarahkan ulang');
                        break;
                    }
                }
            }
            $idMaps['announcement_dismissals'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('assets') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $digest = $lower($row['sha256'] ?? '');
                foreach ($t['assets'] as $candidate) {
                    if ($lower($candidate['sha256'] ?? '') === $digest && strtolower((string) ($candidate['id'] ?? '')) !== $sourceId) {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('assets', $sourceId, $mapped, 'sha256', 'Aset dengan checksum sama cocok; diarahkan ulang');
                        break;
                    }
                }
            }
            $idMaps['assets'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('tenant_domains') as $row) {
            if ($isPlatformSubdomain($row)) continue;
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['tenant_domains'], static fn (array $item): bool => $lower($item['hostname'] ?? '') === $lower($row['hostname'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetDomains[$sourceId])) {
                        $block('domain_conflict', 'Hostname domain bentrok dengan baris target lain', ['table' => 'tenant_domains', 'key' => 'hostname', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('tenant_domains', $sourceId, $mapped, 'hostname', 'Hostname domain cocok; domain target diarahkan ulang');
                    }
                }
            }
            $idMaps['tenant_domains'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('webhook_endpoints') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId !== null) $idMaps['webhook_endpoints'][$sourceId] = $sourceId;
        }
        foreach ($bundle->table('webhook_deliveries') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $mappedEndpoint = $lower($mapId('webhook_endpoints', $row['endpoint_id'] ?? null));
                foreach ($t['webhook_deliveries'] as $candidate) {
                    if ($lower($candidate['endpoint_id'] ?? '') === $mappedEndpoint && (string) ($candidate['idempotency_key'] ?? '') === (string) ($row['idempotency_key'] ?? '') && strtolower((string) ($candidate['id'] ?? '')) !== $sourceId) {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('webhook_deliveries', $sourceId, $mapped, 'endpoint_idempotency', 'Delivery webhook cocok; diarahkan ulang');
                        break;
                    }
                }
            }
            $idMaps['webhook_deliveries'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('inbound_payment_webhooks') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                foreach ($t['inbound_payment_webhooks'] as $candidate) {
                    if ((string) ($candidate['gateway'] ?? '') === (string) ($row['gateway'] ?? '') && (string) ($candidate['event_id'] ?? '') === (string) ($row['event_id'] ?? '') && strtolower((string) ($candidate['id'] ?? '')) !== $sourceId) {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('inbound_payment_webhooks', $sourceId, $mapped, 'gateway_event_id', 'Webhook pembayaran masuk cocok; diarahkan ulang');
                        break;
                    }
                }
            }
            $idMaps['inbound_payment_webhooks'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('tenant_payment_gateways') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['tenant_payment_gateways'], static fn (array $item): bool => (string) ($item['provider'] ?? '') === (string) ($row['provider'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetGateways[$sourceId])) {
                        $block('payment_gateway_conflict', 'Provider payment gateway bentrok dengan baris target lain', ['table' => 'tenant_payment_gateways', 'key' => 'provider', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('tenant_payment_gateways', $sourceId, $mapped, 'provider', 'Payment gateway cocok; diarahkan ulang');
                    }
                }
                foreach ($t['tenant_payment_gateways'] as $candidate) {
                    if ((string) ($candidate['webhook_token'] ?? '') === (string) ($row['webhook_token'] ?? '') && strtolower((string) ($candidate['id'] ?? '')) !== $mapped) {
                        $block('payment_gateway_token_conflict', 'Token webhook payment gateway bentrok dengan provider lain', ['table' => 'tenant_payment_gateways', 'key' => 'webhook_token', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    }
                }
            }
            $idMaps['tenant_payment_gateways'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('payment_transactions') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $mappedMember = $lower($mapId('member_users', $row['member_id'] ?? null));
                $candidates = array_values(array_filter($t['payment_transactions'], static fn (array $item): bool => (string) ($item['order_id'] ?? '') === (string) ($row['order_id'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    $candidate = $candidates[0];
                    if (isset($targetPayments[$sourceId])) {
                        $block('payment_order_conflict', 'Order pembayaran bentrok dengan baris target lain', ['table' => 'payment_transactions', 'key' => 'order_id', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } elseif ($lower($candidate['member_id'] ?? '') !== $mappedMember || (string) ($candidate['amount_mikro_sen'] ?? '') !== (string) ($row['amount_mikro_sen'] ?? '')) {
                        $block('payment_order_conflict', 'Order pembayaran sama memiliki member/jumlah berbeda', ['table' => 'payment_transactions', 'key' => 'order_id', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('payment_transactions', $sourceId, $mapped, 'order_id', 'Order pembayaran cocok; diarahkan ulang');
                    }
                }
                if (!empty($row['idempotency_key'])) {
                    foreach ($t['payment_transactions'] as $candidate) {
                        if ($lower($candidate['member_id'] ?? '') === $mappedMember && (string) ($candidate['idempotency_key'] ?? '') === (string) $row['idempotency_key'] && strtolower((string) ($candidate['id'] ?? '')) !== $mapped) {
                            $block('payment_idempotency_conflict', 'Idempotency transaksi pembayaran bentrok dengan baris target', ['table' => 'payment_transactions', 'key' => 'member_idempotency', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidate['id'])]);
                        }
                    }
                }
            }
            $idMaps['payment_transactions'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('reseller_credentials') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                $candidates = array_values(array_filter($t['reseller_credentials'], static fn (array $item): bool => (string) ($item['kind'] ?? '') === (string) ($row['kind'] ?? '') && strtolower((string) ($item['id'] ?? '')) !== $sourceId));
                if ($candidates !== []) {
                    if (isset($targetCredentials[$sourceId])) {
                        $block('credential_kind_conflict', 'Jenis kredensial bentrok dengan baris target lain', ['table' => 'reseller_credentials', 'key' => 'kind', 'sourceId' => $sourceId, 'targetId' => strtolower((string) $candidates[0]['id'])]);
                    } else {
                        $mapped = strtolower((string) $candidates[0]['id']);
                        $relink('reseller_credentials', $sourceId, $mapped, 'kind', 'Kredensial pusat cocok; diarahkan ulang');
                    }
                }
            }
            $idMaps['reseller_credentials'][$sourceId] = $mapped;
        }
        foreach ($bundle->table('request_logs') as $row) {
            $sourceId = $uuid($row['id'] ?? null);
            if ($sourceId === null) continue;
            $mapped = $sourceId;
            if ($mode === 'merge') {
                foreach ($t['request_logs'] as $candidate) {
                    if ((string) ($candidate['request_id'] ?? '') === (string) ($row['request_id'] ?? '') && strtolower((string) ($candidate['id'] ?? '')) !== $sourceId) {
                        $mapped = strtolower((string) $candidate['id']);
                        $relink('request_logs', $sourceId, $mapped, 'request_id', 'Request log cocok; diarahkan ulang');
                        break;
                    }
                }
            }
            $idMaps['request_logs'][$sourceId] = $mapped;
        }
        foreach (['referral_rules', 'notifications', 'audit_logs'] as $table) {
            foreach ($bundle->table($table) as $row) {
                $sourceId = $uuid($row['id'] ?? null);
                if ($sourceId !== null) $idMaps[$table][$sourceId] = $sourceId;
            }
        }

        $stripSecrets = static function (array $row): array {
            foreach (array_keys(self::PLAINTEXT_SECRET_FIELDS) as $field) unset($row[$field]);
            return $row;
        };
        $transformRow = static function (string $table, array $source) use ($stripSecrets, $uuid, &$idMaps, $mapId): array {
            $row = $stripSecrets($source);
            $sourceId = $uuid($source['id'] ?? null);
            if ($sourceId !== null && array_key_exists('id', $row)) {
                $row['id'] = $idMaps[$table][$sourceId] ?? $sourceId;
            }
            $map = static function (string $field, string $parent) use (&$row, $mapId): void {
                if (array_key_exists($field, $row) && $row[$field] !== null && $row[$field] !== '') {
                    $row[$field] = $mapId($parent, $row[$field]);
                }
            };
            switch ($table) {
                case 'member_users':
                    $map('referred_by_member_id', 'member_users');
                    break;
                case 'member_wallets':
                case 'member_ledger_transactions':
                    $map('member_id', 'member_users');
                    break;
                case 'member_api_keys':
                    $map('member_id', 'member_users');
                    if (isset($row['allowed_model_ids']) && is_array($row['allowed_model_ids'])) {
                        $row['allowed_model_ids'] = array_map(static function (mixed $item) use ($idMaps, $uuid): mixed {
                            $id = $uuid($item);
                            return $id !== null ? ($idMaps['model_aliases'][$id] ?? $item) : $item;
                        }, $row['allowed_model_ids']);
                    }
                    break;
                case 'model_sell_prices':
                    $map('updated_by', 'staff_users');
                    break;
                case 'plans':
                    $map('created_by', 'staff_users');
                    if (isset($row['allowed_model_ids']) && is_array($row['allowed_model_ids'])) {
                        $row['allowed_model_ids'] = array_map(static function (mixed $item) use ($idMaps, $uuid): mixed {
                            $id = $uuid($item);
                            return $id !== null ? ($idMaps['model_aliases'][$id] ?? $item) : $item;
                        }, $row['allowed_model_ids']);
                    }
                    break;
                case 'plan_purchases':
                    $map('plan_id', 'plans');
                    $map('member_id', 'member_users');
                    break;
                case 'member_entitlements':
                    $map('member_id', 'member_users');
                    $map('plan_id', 'plans');
                    if (isset($row['allowed_model_ids']) && is_array($row['allowed_model_ids'])) {
                        $row['allowed_model_ids'] = array_map(static function (mixed $item) use ($idMaps, $uuid): mixed {
                            $id = $uuid($item);
                            return $id !== null ? ($idMaps['model_aliases'][$id] ?? $item) : $item;
                        }, $row['allowed_model_ids']);
                    }
                    break;
                case 'vouchers':
                    $map('created_by', 'staff_users');
                    break;
                case 'voucher_redemptions':
                    $map('voucher_id', 'vouchers');
                    $map('member_id', 'member_users');
                    break;
                case 'referral_rules':
                    $map('updated_by', 'staff_users');
                    break;
                case 'referral_rewards':
                    $map('referrer_member_id', 'member_users');
                    $map('referee_member_id', 'member_users');
                    break;
                case 'announcements':
                    $map('created_by', 'staff_users');
                    break;
                case 'announcement_dismissals':
                    $map('announcement_id', 'announcements');
                    $map('member_id', 'member_users');
                    break;
                case 'assets':
                    $map('uploaded_by', 'staff_users');
                    break;
                case 'webhook_endpoints':
                    $map('created_by', 'staff_users');
                    break;
                case 'webhook_deliveries':
                    $map('endpoint_id', 'webhook_endpoints');
                    break;
                case 'tenant_payment_gateways':
                    $map('created_by', 'staff_users');
                    break;
                case 'payment_transactions':
                    $map('member_id', 'member_users');
                    break;
                case 'tenant_email_settings':
                    $map('updated_by', 'staff_users');
                    break;
                case 'reseller_credentials':
                    $map('created_by', 'staff_users');
                    break;
                case 'notifications':
                    $map('member_id', 'member_users');
                    break;
                case 'request_logs':
                    $map('member_id', 'member_users');
                    $map('member_key_id', 'member_api_keys');
                    break;
                case 'audit_logs':
                    $actorType = (string) ($source['actor_type'] ?? '');
                    if ($actorType === 'staff') $map('actor_id', 'staff_users');
                    elseif ($actorType === 'member') $map('actor_id', 'member_users');
                    $targetType = (string) ($source['target_type'] ?? '');
                    if ($targetType === 'member') $map('target_id', 'member_users');
                    elseif ($targetType === 'staff') $map('target_id', 'staff_users');
                    break;
            }
            return $row;
        };

        // Build output tables: merge starts with target rows; replace starts empty.
        $out = [];
        foreach (Entities::TABLES as $table) {
            $out[$table] = [];
            if ($mode === 'merge') {
                foreach (($t[$table] ?? []) as $row) {
                    $out[$table][self::rowKey($table, $row)] = $row;
                }
            }
        }
        $reconciliation = [];
        $bundleMembersById = [];
        foreach ($bundle->table('member_users') as $row) {
            $id = $uuid($row['id'] ?? null);
            if ($id !== null) $bundleMembersById[$id] = $row;
        }
        $targetMemberWallet = [];
        foreach (($t['member_wallets'] ?? []) as $row) $targetMemberWallet[$lower($row['member_id'] ?? '')] = $row;
        $targetMemberLedger = [];
        foreach (($t['member_ledger_transactions'] ?? []) as $row) $targetMemberLedger[$lower($row['member_id'] ?? '')][] = $row;

        foreach ($bundle->table('member_wallets') as $walletSource) {
            $walletSourceId = $uuid($walletSource['id'] ?? null);
            if ($walletSourceId === null) continue;
            $sourceMemberId = $lower($walletSource['member_id'] ?? '');
            $mappedMemberId = $lower($idMaps['member_users'][$sourceMemberId] ?? $sourceMemberId);
            $mappedWalletId = $idMaps['member_wallets'][$walletSourceId] ?? $walletSourceId;
            $memberSource = $bundleMembersById[$sourceMemberId] ?? null;
            $sourceLedger = array_values(array_filter($bundle->table('member_ledger_transactions'), static fn (array $row): bool => $lower($row['member_id'] ?? '') === $sourceMemberId));
            $incomingAvailable = Decimal::parse($walletSource['available_balance'] ?? null);
            $incomingReserved = Decimal::parse($walletSource['reserved_balance'] ?? null);
            $incomingVersion = Decimal::parse($walletSource['version'] ?? null);
            $existingAvailable = '0';
            $existingReserved = '0';
            $existingLedgerCount = 0;
            $ledgerAdded = 0;
            $ledgerSkipped = 0;
            $memberOk = true;
            $finalAvailable = $incomingAvailable;
            $finalReserved = $incomingReserved;
            $finalVersion = $incomingVersion;

            if ($mode === 'replace') {
                $runningAvailable = '0';
                $runningReserved = '0';
                $runningVersion = '0';
                foreach ($sourceLedger as $ledgerSource) {
                    $ledgerSourceId = $uuid($ledgerSource['id'] ?? null);
                    if ($ledgerSourceId === null) continue;
                    $amount = Decimal::parse($ledgerSource['amount'] ?? null);
                    $reservedDelta = Decimal::parse($ledgerSource['reserved_delta'] ?? null);
                    $runningAvailable = Decimal::add($runningAvailable, $amount);
                    $runningReserved = Decimal::add($runningReserved, $reservedDelta);
                    $runningVersion = Decimal::add($runningVersion, '1');
                    if (Decimal::isNegative($runningAvailable) || Decimal::isNegative($runningReserved)) {
                        $block('negative_balance', 'Saldo member menjadi negatif', ['table' => 'member_ledger_transactions', 'sourceId' => $ledgerSourceId]);
                        $memberOk = false;
                    }
                    $transformed = $transformRow('member_ledger_transactions', $ledgerSource);
                    $transformed['id'] = $ledgerSourceId;
                    $transformed['member_id'] = $mappedMemberId;
                    $transformed['balance_after'] = $runningAvailable;
                    $transformed['reserved_after'] = $runningReserved;
                    $transformed['wallet_version'] = $runningVersion;
                    $out['member_ledger_transactions'][$ledgerSourceId] = $transformed;
                    $ledgerAdded++;
                }
                if (Decimal::cmp($runningAvailable, $finalAvailable) !== 0 || Decimal::cmp($runningReserved, $finalReserved) !== 0 || Decimal::cmp($runningVersion, $finalVersion) !== 0) {
                    $block('balance_ledger_mismatch', 'Saldo wallet tidak sama dengan penjumlahan ledger', ['table' => 'member_wallets', 'sourceId' => $walletSourceId]);
                    $memberOk = false;
                }
                $finalAvailable = $runningAvailable;
                $finalReserved = $runningReserved;
                $finalVersion = $runningVersion;
            } else {
                $targetWallet = $targetMemberWallet[$mappedMemberId] ?? null;
                $targetLedgerRows = $targetMemberLedger[$mappedMemberId] ?? [];
                $targetSumAvailable = '0';
                $targetSumReserved = '0';
                foreach ($targetLedgerRows as $row) {
                    $targetSumAvailable = Decimal::add($targetSumAvailable, Decimal::parse($row['amount'] ?? null));
                    $targetSumReserved = Decimal::add($targetSumReserved, Decimal::parse($row['reserved_delta'] ?? null));
                }
                $existingLedgerCount = count($targetLedgerRows);
                if ($targetWallet !== null) {
                    $existingAvailable = Decimal::parse($targetWallet['available_balance'] ?? null);
                    $existingReserved = Decimal::parse($targetWallet['reserved_balance'] ?? null);
                    $targetVersion = Decimal::parse($targetWallet['version'] ?? null);
                    if (Decimal::cmp($existingAvailable, $targetSumAvailable) !== 0 || Decimal::cmp($existingReserved, $targetSumReserved) !== 0 || Decimal::cmp($targetVersion, (string) count($targetLedgerRows)) !== 0) {
                        $block('target_ledger_inconsistent', 'Wallet target yang sudah ada tidak cocok dengan ledger target', ['table' => 'member_wallets', 'sourceId' => $walletSourceId]);
                        $memberOk = false;
                    }
                } elseif ($targetLedgerRows !== []) {
                    $block('target_wallet_missing', 'Ledger target ditemukan tanpa wallet target', ['table' => 'member_wallets', 'sourceId' => $walletSourceId]);
                    $memberOk = false;
                }
                $runningAvailable = $existingAvailable;
                $runningReserved = $existingReserved;
                $runningVersion = (string) count($targetLedgerRows);
                $existingIds = [];
                foreach ($targetLedgerRows as $row) {
                    $id = $lower($row['id'] ?? '');
                    if ($id !== '') $existingIds[$id] = true;
                }
                $existingIdem = [];
                foreach ($targetLedgerRows as $row) {
                    if (!empty($row['idempotency_key'])) $existingIdem[(string) $row['idempotency_key']] = $row;
                }
                foreach ($sourceLedger as $ledgerSource) {
                    $ledgerSourceId = $uuid($ledgerSource['id'] ?? null);
                    if ($ledgerSourceId === null) continue;
                    $amount = Decimal::parse($ledgerSource['amount'] ?? null);
                    $reservedDelta = Decimal::parse($ledgerSource['reserved_delta'] ?? null);
                    if (isset($existingIds[$ledgerSourceId])) {
                        $ledgerSkipped++;
                        continue;
                    }
                    $idem = !empty($ledgerSource['idempotency_key']) ? (string) $ledgerSource['idempotency_key'] : null;
                    if ($idem !== null && isset($existingIdem[$idem])) {
                        $existingRow = $existingIdem[$idem];
                        if ($lower($existingRow['member_id'] ?? '') !== $mappedMemberId
                            || (string) ($existingRow['type'] ?? '') !== (string) ($ledgerSource['type'] ?? '')
                            || (string) ($existingRow['amount'] ?? '') !== (string) ($ledgerSource['amount'] ?? '')
                            || (string) ($existingRow['reserved_delta'] ?? '') !== (string) ($ledgerSource['reserved_delta'] ?? '')) {
                            $block('ledger_idempotency_conflict', 'Idempotency ledger bentrok dengan transaksi target berbeda', ['table' => 'member_ledger_transactions', 'sourceId' => $ledgerSourceId, 'targetId' => $lower($existingRow['id'] ?? '')]);
                            $memberOk = false;
                        } else {
                            $ledgerSkipped++;
                        }
                        continue;
                    }
                    $runningAvailable = Decimal::add($runningAvailable, $amount);
                    $runningReserved = Decimal::add($runningReserved, $reservedDelta);
                    $runningVersion = Decimal::add($runningVersion, '1');
                    if (Decimal::isNegative($runningAvailable) || Decimal::isNegative($runningReserved)) {
                        $block('negative_balance', 'Saldo member menjadi negatif setelah penggabungan', ['table' => 'member_ledger_transactions', 'sourceId' => $ledgerSourceId]);
                        $memberOk = false;
                    }
                    $transformed = $transformRow('member_ledger_transactions', $ledgerSource);
                    $transformed['id'] = $ledgerSourceId;
                    $transformed['member_id'] = $mappedMemberId;
                    $transformed['balance_after'] = $runningAvailable;
                    $transformed['reserved_after'] = $runningReserved;
                    $transformed['wallet_version'] = $runningVersion;
                    $out['member_ledger_transactions'][$ledgerSourceId] = $transformed;
                    $existingIds[$ledgerSourceId] = true;
                    if ($idem !== null) $existingIdem[$idem] = $transformed;
                    $ledgerAdded++;
                }
                $finalAvailable = $runningAvailable;
                $finalReserved = $runningReserved;
                $finalVersion = $runningVersion;
            }
            if (Decimal::cmp($finalVersion, (string) ($existingLedgerCount + $ledgerAdded)) !== 0 || Decimal::isNegative($finalAvailable) || Decimal::isNegative($finalReserved)) {
                $block('balance_ledger_mismatch', 'Rekonsiliasi saldo wallet dan ledger gagal', ['table' => 'member_wallets', 'sourceId' => $walletSourceId]);
                $memberOk = false;
            }
            $walletRow = $transformRow('member_wallets', $walletSource);
            $walletRow['id'] = $mappedWalletId;
            $walletRow['member_id'] = $mappedMemberId;
            $walletRow['available_balance'] = $finalAvailable;
            $walletRow['reserved_balance'] = $finalReserved;
            $walletRow['version'] = $finalVersion;
            if ($mode === 'merge' && ($targetMemberWallet[$mappedMemberId] ?? null) !== null) {
                $walletRow['created_at'] = $targetMemberWallet[$mappedMemberId]['created_at'] ?? ($walletRow['created_at'] ?? null);
                $walletRow['updated_at'] = $targetMemberWallet[$mappedMemberId]['updated_at'] ?? ($walletRow['updated_at'] ?? $walletRow['created_at']);
            }
            $out['member_wallets'][$mappedWalletId] = $walletRow;
            $reconciliation[] = [
                'memberId' => $mappedMemberId,
                'memberRef' => $memberSource !== null ? ($memberSource['member_ref'] ?? null) : null,
                'emailMasked' => $memberSource !== null && is_string($memberSource['email'] ?? null) && str_contains($memberSource['email'], '@')
                    ? substr($memberSource['email'], 0, 1) . '***@' . explode('@', $memberSource['email'], 2)[1]
                    : null,
                'existingAvailable' => $existingAvailable,
                'existingReserved' => $existingReserved,
                'existingLedgerRows' => $existingLedgerCount,
                'incomingAvailable' => $incomingAvailable,
                'incomingReserved' => $incomingReserved,
                'incomingLedgerRows' => count($sourceLedger),
                'finalAvailable' => $finalAvailable,
                'finalReserved' => $finalReserved,
                'finalLedgerRows' => (int) $finalVersion,
                'ledgerRowsAdded' => $ledgerAdded,
                'ledgerRowsSkipped' => $ledgerSkipped,
                'status' => $memberOk ? 'ok' : 'failed',
            ];
        }

        // Copy all other entity rows into output.
        foreach (Entities::TABLES as $table) {
            if ($table === 'member_wallets' || $table === 'member_ledger_transactions') continue;
            foreach ($bundle->table($table) as $source) {
                if ($table === 'tenant_domains' && $isPlatformSubdomain($source)) continue;
                $row = $transformRow($table, $source);
                $key = self::rowKey($table, $row);
                $out[$table][$key] = $row;
            }
        }
        if ($mode === 'merge') {
            $bundleStaffIds = [];
            foreach ($bundle->table('staff_users') as $row) {
                $id = $uuid($row['id'] ?? null);
                if ($id !== null) $bundleStaffIds[$idMaps['staff_users'][$id] ?? $id] = true;
            }
            $bundleStaffEmails = [];
            foreach ($bundle->table('staff_users') as $row) $bundleStaffEmails[$lower($row['email'] ?? '')] = true;
            foreach ($out['staff_users'] as $key => $row) {
                if (($row['role'] ?? '') === 'owner' && !isset($bundleStaffIds[$lower($row['id'] ?? '')]) && !isset($bundleStaffEmails[$lower($row['email'] ?? '')])) {
                    unset($out['staff_users'][$key]);
                }
            }
        }

        $tables = [];
        $storedCounts = [];
        foreach (Entities::TABLES as $table) {
            $tables[$table] = array_values($out[$table]);
            $storedCounts[$table] = count($tables[$table]);
        }
        $blocking = array_values(array_filter($conflicts, static fn (array $c): bool => $c['severity'] === 'blocking'));
        $warnings = array_values(array_filter($conflicts, static fn (array $c): bool => $c['severity'] === 'warning'));
        $hasBlocking = $blocking !== [];
        $rowCounts = [];
        foreach (Entities::TABLES as $table) $rowCounts[$table] = count($bundle->table($table));
        $hasConflict = static function (string $code) use ($conflicts): bool {
            foreach ($conflicts as $conflict) {
                if ($conflict['code'] === $code) return true;
            }
            return false;
        };
        $checks = [
            ['id' => 'bundle_integrity', 'label' => 'Checksum, format, dan versi bundle', 'status' => 'pass', 'message' => 'Bundle terdekripsi, checksum dan format menvora-migration-bundle/1 valid'],
            ['id' => 'row_counts', 'label' => 'Jumlah baris per tabel', 'status' => $hasConflict('row_count_mismatch') ? 'fail' : 'pass', 'message' => 'Jumlah baris diperiksa terhadap manifest'],
            ['id' => 'foreign_keys', 'label' => 'Referensi foreign key', 'status' => $hasConflict('foreign_key_missing') ? 'fail' : 'pass', 'message' => 'Referensi foreign key diperiksa'],
            ['id' => 'asset_checksums', 'label' => 'Checksum aset', 'status' => ($hasConflict('asset_missing') || $hasConflict('asset_checksum_mismatch') || $hasConflict('asset_row_missing')) ? 'fail' : 'pass', 'message' => 'Checksum dan ukuran aset diperiksa'],
            ['id' => 'secret_reencryption', 'label' => 'Kompatibilitas re-enkripsi secret', 'status' => $secretBlocks > 0 ? 'fail' : ($secretTotal > 0 ? 'pass' : 'warning'), 'message' => $secretBlocks > 0 ? 'Ada secret yang tidak kompatibel untuk dienkripsi ulang' : $secretTotal . ' secret ditandai untuk dienkripsi ulang; field _enc diteruskan'],
            ['id' => 'credential_hashes', 'label' => 'Kompatibilitas hash kredensial', 'status' => $hasConflict('credential_hash_incompatible') ? 'fail' : 'pass', 'message' => 'Hash password dan API key diperiksa'],
            ['id' => 'balance_ledger', 'label' => 'Rekonsiliasi saldo = penjumlahan ledger', 'status' => (array_filter($reconciliation, static fn (array $r): bool => $r['status'] !== 'ok') === [] && !$hasConflict('balance_ledger_mismatch')) ? 'pass' : 'fail', 'message' => 'Saldo wallet dan ledger member direkonsiliasi'],
            ['id' => 'merge_conflicts', 'label' => $mode === 'merge' ? 'Konflik merge dan natural key' : 'Aturan mode replace', 'status' => $hasBlocking ? 'fail' : ($warnings !== [] ? 'warning' : 'pass'), 'message' => $mode === 'merge' ? ($hasBlocking ? 'Dry-run gagal karena ada konflik tidak aman' : ($warnings !== [] ? 'Tidak ada konflik tidak aman; sebagian baris dicocokkan lewat natural key' : 'Tidak ada konflik merge')) : ($hasBlocking ? 'Bundle memiliki masalah yang menghalangi replace' : 'Replace akan mengganti seluruh data operasional dan mempertahankan lisensi panel target')],
            ['id' => 'owner_presence', 'label' => 'Owner dan staff bundle', 'status' => $owners !== [] ? 'pass' : 'fail', 'message' => $owners !== [] ? 'Bundle memiliki owner aktif' : 'Bundle tidak memiliki owner aktif'],
        ];
        $allChecksPass = true;
        foreach ($checks as $check) {
            if ($check['status'] === 'fail') $allChecksPass = false;
        }
        $ok = !$hasBlocking && $allChecksPass;
        $report = [
            'ok' => $ok,
            'canCommit' => $ok,
            'mode' => $mode,
            'migrationId' => $bundle->migrationId(),
            'formatVersion' => $bundle->formatVersion(),
            'checksum' => $manifest['checksum'],
            'rowCounts' => $rowCounts,
            'storedCounts' => $storedCounts,
            'checks' => $checks,
            'conflicts' => $conflicts,
            'membersReconciliation' => $reconciliation,
            'assets' => [
                'count' => count($manifest['assets']),
                'totalBytes' => array_sum(array_map(static fn (array $a): int => (int) $a['byteSize'], $manifest['assets'])),
                'skippedPlatformDomains' => $skippedPlatformDomains,
            ],
            'secrets' => ['reencrypted' => $reencrypted, 'passthrough' => $passthrough, 'total' => $secretTotal],
            'replace' => ['requiresExtraConfirmation' => $mode === 'replace', 'backupRetentionDays' => 7],
            'alreadyImported' => false,
            'summary' => $ok
                ? 'Dry-run ' . $mode . ' siap: ' . count(Entities::TABLES) . ' tabel, ' . count($manifest['assets']) . ' aset, ' . count($reconciliation) . ' member terekonsiliasi.'
                : 'Dry-run ' . $mode . ' menemukan ' . count($blocking) . ' konflik yang harus diperbaiki.',
        ];
        return ['report' => $report, 'tables' => $tables, 'idMaps' => $idMaps];
    }

    /**
     * @param array<string, list<array<string, mixed>>> $tables
     * @return array<string, mixed>
     */
    private static function summaryFromTables(array $tables, ?\PDO $pdo = null, ?string $migrationId = null): array
    {
        $counts = [];
        foreach (Entities::TABLES as $table) $counts[$table] = count($tables[$table] ?? []);
        $walletsByMember = [];
        foreach (($tables['member_wallets'] ?? []) as $row) $walletsByMember[strtolower((string) ($row['member_id'] ?? ''))] = $row;
        $ledgerByMember = [];
        foreach (($tables['member_ledger_transactions'] ?? []) as $row) $ledgerByMember[strtolower((string) ($row['member_id'] ?? ''))][] = $row;
        $totalAvailable = '0';
        $totalReserved = '0';
        foreach ($walletsByMember as $row) {
            $totalAvailable = Decimal::add($totalAvailable, Decimal::parse($row['available_balance'] ?? '0'));
            $totalReserved = Decimal::add($totalReserved, Decimal::parse($row['reserved_balance'] ?? '0'));
        }
        $totalLedgerRows = count($tables['member_ledger_transactions'] ?? []);
        $blobs = [];
        if ($pdo !== null && self::tableExists($pdo, 'p_asset_blobs')) {
            foreach ($pdo->query('SELECT asset_id, content FROM p_asset_blobs')->fetchAll(\PDO::FETCH_ASSOC) as $row) {
                $blobs[strtolower((string) $row['asset_id'])] = (string) $row['content'];
            }
        }
        $assets = [];
        foreach (($tables['assets'] ?? []) as $row) {
            $id = strtolower((string) ($row['id'] ?? ''));
            $bytes = $blobs[$id] ?? '';
            $assets[] = [
                'id' => $id,
                'kind' => (string) ($row['kind'] ?? ''),
                'mime' => (string) ($row['mime'] ?? ''),
                'sha256' => (string) ($row['sha256'] ?? ''),
                'byteSize' => (int) ($row['byte_size'] ?? 0),
                'contentSha256' => hash('sha256', $bytes),
            ];
        }
        usort($assets, static fn (array $a, array $b): int => strcmp($a['sha256'], $b['sha256']));
        $ownerEmails = [];
        foreach (($tables['staff_users'] ?? []) as $row) {
            if (($row['role'] ?? '') === 'owner') $ownerEmails[] = (string) ($row['email'] ?? '');
        }
        sort($ownerEmails);
        $memberEmails = [];
        foreach (($tables['member_users'] ?? []) as $row) $memberEmails[] = (string) ($row['email'] ?? '');
        sort($memberEmails);
        $platformSubdomains = 0;
        foreach (($tables['tenant_domains'] ?? []) as $row) {
            if (strtolower((string) ($row['kind'] ?? '')) === 'subdomain'
                && str_ends_with(strtolower((string) ($row['hostname'] ?? '')), self::PLATFORM_SUBDOMAIN_SUFFIX)) {
                $platformSubdomains++;
            }
        }
        return [
            'schemaVersion' => self::SCHEMA_VERSION,
            'migrationId' => $migrationId,
            'counts' => $counts,
            'totalAvailable' => $totalAvailable,
            'totalReserved' => $totalReserved,
            'totalLedgerRows' => $totalLedgerRows,
            'assets' => $assets,
            'ownerEmail' => $ownerEmails[0] ?? null,
            'memberEmails' => $memberEmails,
            'platformSubdomains' => $platformSubdomains,
        ];
    }
}
