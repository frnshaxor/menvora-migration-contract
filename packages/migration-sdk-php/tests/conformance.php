<?php

declare(strict_types=1);

/**
 * Standalone PHP SDK + reference importer conformance test against the golden fixture.
 * Run: php packages/migration-sdk-php/tests/conformance.php
 */

require __DIR__ . '/../autoload.php';

use Menvora\Migration\Crypto;
use Menvora\Migration\Entities;
use Menvora\Migration\Fixture;
use Menvora\Migration\JsonSchemaValidator;
use Menvora\Migration\Manifest;
use Menvora\Migration\MigrationException;
use Menvora\Migration\ReferenceImporter;

$assertions = 0;
function ok(bool $condition, string $message): void
{
    global $assertions;
    $assertions++;
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

function same(mixed $expected, mixed $actual, string $message): void
{
    ok($expected === $actual, $message . ' (expected ' . json_encode($expected) . ', got ' . json_encode($actual) . ')');
}

/** @return list<array<string, mixed>> */
function docs(PDO $pdo, string $table): array
{
    $rows = [];
    foreach ($pdo->query('SELECT doc FROM p_' . $table)->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $rows[] = json_decode((string) $row['doc'], true);
    }
    return $rows;
}

function seedTargetAlice(PDO $pdo, string $license): void
{
    ReferenceImporter::initSchema($pdo);
    $meta = $pdo->prepare('INSERT OR REPLACE INTO p_meta (key, value) VALUES (?, ?)');
    $meta->execute(['panel_license', $license]);
    $aliceId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    $walletId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    $ledgerId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    $insert = $pdo->prepare('INSERT INTO p_member_users (row_key, doc) VALUES (?, ?)');
    $insert->execute([$aliceId, json_encode([
        'id' => $aliceId,
        'tenant_id' => '10000000-0000-4000-8000-000000000001',
        'member_ref' => 'TGT-ALICE-001',
        'email' => 'alice@example.test',
        'password_hash' => '$argon2id$v=19$m=19456,t=2,p=1$Zml4dHVyZXNhbHQ$ZmFrZWhhc2hmaXh0dXJlMDAwMDAwMDAwMDAwMDAwMDA',
        'name' => 'Alice Target',
        'status' => 'active',
        'referral_code' => 'TGTALICE',
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
    $insert = $pdo->prepare('INSERT INTO p_member_wallets (row_key, doc) VALUES (?, ?)');
    $insert->execute([$walletId, json_encode([
        'id' => $walletId,
        'tenant_id' => '10000000-0000-4000-8000-000000000001',
        'member_id' => $aliceId,
        'available_balance' => '1000000000',
        'reserved_balance' => '0',
        'version' => '1',
        'created_at' => '2026-12-01T00:00:00.000Z',
        'updated_at' => '2026-12-01T00:00:00.000Z',
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
    $insert = $pdo->prepare('INSERT INTO p_member_ledger_transactions (row_key, doc) VALUES (?, ?)');
    $insert->execute([$ledgerId, json_encode([
        'id' => $ledgerId,
        'tenant_id' => '10000000-0000-4000-8000-000000000001',
        'member_id' => $aliceId,
        'type' => 'topup',
        'amount' => '1000000000',
        'reserved_delta' => '0',
        'balance_after' => '1000000000',
        'reserved_after' => '0',
        'wallet_version' => '1',
        'idempotency_key' => 'target-alice-existing',
        'created_at' => '2026-12-01T00:00:00.000Z',
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
    $insert = $pdo->prepare('INSERT INTO p_model_aliases (row_key, doc) VALUES (?, ?)');
    $insert->execute(['dddddddd-dddd-4ddd-8ddd-dddddddddddd', json_encode([
        'id' => 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
        'tenant_id' => '10000000-0000-4000-8000-000000000001',
        'alias' => 'target/only-alias',
        'target_public_model_id' => 'target/only-model',
        'enabled' => true,
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
}

$fixtureDir = __DIR__ . '/../../../apps/api/fixtures/migration-bundle-v1';
$passphrase = 'correct horse battery staple fixture';
$tmpFiles = [];
try {
    $fixture = Fixture::loadDirectory($fixtureDir);
    $built = Fixture::buildBundleFromDirectory($fixtureDir, $passphrase, [
        'chunkSize' => 2048,
        'kdf' => ['memoryKiB' => 8192, 'timeCost' => 1, 'parallelism' => 1],
    ]);
    $bundleBytes = $built['bundle'];
    ok(str_starts_with($bundleBytes, 'MVBUNDL1'), 'bundle magic');

    // Manifest schema + checksum + entities from the fixture.
    $publishedSchema = json_decode((string) file_get_contents(__DIR__ . '/../../../docs/migration/menvora-migration-bundle-v1.schema.json'), true);
    same($publishedSchema, JsonSchemaValidator::manifestSchema(), 'PHP schema copy matches published JSON Schema');
    same([], JsonSchemaValidator::validate($fixture['manifest']), 'golden manifest matches published JSON Schema');
    $manifestCheck = Manifest::validate($fixture['manifest']);
    ok($manifestCheck['ok'] === true, 'manifest semantic validation passes');
    $schemaBad = $fixture['manifest'];
    $schemaBad['formatVersion'] = 'menvora-migration-bundle/2';
    $badResult = Manifest::validate($schemaBad);
    ok($badResult['ok'] === false && $badResult['code'] === 'unsupported_format_version', 'unsupported version rejected');

    $bundle = Crypto::decryptBundle($bundleBytes, $passphrase);
    same('16200000-0000-4000-8000-000000000162', $bundle->migrationId(), 'migrationId exposed');
    same(2, count($bundle->table('member_users')), 'member_users entity rows exposed');
    same('alice@example.test', $bundle->table('member_users')[0]['email'], 'member row content exposed');
    same(1, count($bundle->table('model_aliases')), 'model_aliases rows exposed');
    same(hash('sha256', $fixture['files']['assets/logo-fixture.png']), hash('sha256', (string) $bundle->asset('00000000-0000-4000-8000-00000000c001')), 'asset bytes exposed');
    same(30, count($bundle->tables()), 'all 30 entity tables exposed');

    // Decryption failures are generic and fail closed.
    $wrongCode = null;
    try {
        Crypto::decryptBundle($bundleBytes, 'wrong passphrase');
    } catch (MigrationException $exception) {
        $wrongCode = $exception->errorCode;
    }
    same('decryption_failed', $wrongCode, 'wrong passphrase rejected');
    $tampered = $bundleBytes;
    $tampered[strlen($tampered) - 1] = chr(ord($tampered[strlen($tampered) - 1]) ^ 0xff);
    $tamperCode = null;
    try {
        Crypto::decryptBundle($tampered, $passphrase);
    } catch (MigrationException $exception) {
        $tamperCode = $exception->errorCode;
    }
    same('decryption_failed', $tamperCode, 'tampered ciphertext rejected');

    // Dry-run on an empty target.
    $dryEmpty = ReferenceImporter::dryRun($bundle, null, 'merge');
    ok($dryEmpty['ok'] === true && $dryEmpty['canCommit'] === true, 'empty target dry-run is ok');
    same(1, $dryEmpty['assets']['skippedPlatformDomains'], 'platform subdomain is reported skipped');

    // Merge import into empty SQLite example schema.
    $dbPath = sys_get_temp_dir() . '/menvora-php-conformance-' . bin2hex(random_bytes(6)) . '.sqlite';
    $tmpFiles[] = $dbPath;
    $pdo = new PDO('sqlite:' . $dbPath);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $merged = ReferenceImporter::import($bundle, $pdo, 'merge', ['now' => '2026-12-30T00:00:00Z']);
    ok($merged['applied'] === true && $merged['report']['ok'] === true, 'merge import succeeds');
    $summary = $merged['summary'];
    same('16200000-0000-4000-8000-000000000162', $summary['migrationId'], 'summary migrationId');
    same(2, $summary['counts']['member_users'], 'summary member count');
    same(2, $summary['counts']['member_wallets'], 'summary wallet count');
    same(8, $summary['counts']['member_ledger_transactions'], 'summary ledger count');
    same(1, $summary['counts']['tenant_domains'], 'platform subdomain skipped from stored domains');
    same('50000000000', $summary['totalAvailable'], 'summary total available');
    same('0', $summary['totalReserved'], 'summary total reserved');
    same(8, $summary['totalLedgerRows'], 'summary ledger rows');
    same('owner@example.test', $summary['ownerEmail'], 'summary owner');
    same(['alice@example.test', 'bob@example.test'], $summary['memberEmails'], 'summary member emails');
    same(0, $summary['platformSubdomains'], 'no platform subdomain stored');
    same(2, count($summary['assets']), 'summary assets');
    same(2, count(docs($pdo, 'member_api_keys')), 'api keys persisted in SQLite table');
    same(2, (int) $pdo->query('SELECT COUNT(*) FROM p_asset_blobs')->fetchColumn(), 'asset blobs persisted');

    // Idempotent retry.
    $retry = ReferenceImporter::import($bundle, $pdo, 'merge', ['now' => '2026-12-30T00:00:00Z']);
    ok($retry['applied'] === false && $retry['report']['alreadyImported'] === true, 'retry is idempotent');
    same($summary, $retry['summary'], 'retry keeps same summary');
    same(8, $pdo->query('SELECT COUNT(*) FROM p_member_ledger_transactions')->fetchColumn(), 'retry does not duplicate ledger rows');

    // Merge relink with existing target member + wallet/ledger reconciliation.
    $relinkPath = sys_get_temp_dir() . '/menvora-php-conformance-' . bin2hex(random_bytes(6)) . '.sqlite';
    $tmpFiles[] = $relinkPath;
    $relinkPdo = new PDO('sqlite:' . $relinkPath);
    $relinkPdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    seedTargetAlice($relinkPdo, 'LICENSE-EXAMPLE-TARGET');
    $dryRelink = ReferenceImporter::dryRun($bundle, $relinkPdo, 'merge');
    ok($dryRelink['ok'] === true, 'merge relink dry-run ok');
    ok(in_array('natural_key_relink', array_column($dryRelink['conflicts'], 'code'), true), 'relink warning reported');
    $relinked = ReferenceImporter::import($bundle, $relinkPdo, 'merge');
    ok($relinked['applied'] === true, 'merge relink applies');
    $aliceRows = array_values(array_filter(docs($relinkPdo, 'member_users'), static fn (array $r): bool => ($r['email'] ?? '') === 'alice@example.test'));
    same(1, count($aliceRows), 'alice not duplicated');
    same('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', $aliceRows[0]['id'], 'alice relinked to target id');
    $wallets = array_values(array_filter(docs($relinkPdo, 'member_wallets'), static fn (array $r): bool => ($r['member_id'] ?? '') === 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
    same(1, count($wallets), 'alice wallet merged');
    same('36000000000', $wallets[0]['available_balance'], 'alice wallet balance combined');
    same('7', $wallets[0]['version'], 'alice wallet version combined');
    $ledgerCount = $relinkPdo->query("SELECT COUNT(*) FROM p_member_ledger_transactions")->fetchColumn();
    same(9, (int) $ledgerCount, 'ledger rows combined without double-count');
    same(2, count(docs($relinkPdo, 'model_aliases')), 'target-only alias preserved');
    same('51000000000', $relinked['summary']['totalAvailable'], 'combined total balance');
    $license = $relinkPdo->query("SELECT value FROM p_meta WHERE key = 'panel_license'")->fetchColumn();
    same('LICENSE-EXAMPLE-TARGET', $license, 'target license preserved during merge');

    // Unsafe alias conflict blocks merge.
    $conflictPath = sys_get_temp_dir() . '/menvora-php-conformance-' . bin2hex(random_bytes(6)) . '.sqlite';
    $tmpFiles[] = $conflictPath;
    $conflictPdo = new PDO('sqlite:' . $conflictPath);
    $conflictPdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    ReferenceImporter::initSchema($conflictPdo);
    $insertAlias = $conflictPdo->prepare('INSERT INTO p_model_aliases (row_key, doc) VALUES (?, ?)');
    $insertAlias->execute(['eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', json_encode([
        'id' => 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
        'alias' => 'frans/chat',
        'target_public_model_id' => 'other/model',
        'enabled' => true,
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
    $dryConflict = ReferenceImporter::dryRun($bundle, $conflictPdo, 'merge');
    ok($dryConflict['ok'] === false, 'alias conflict dry-run fails');
    ok(in_array('alias_target_conflict', array_column($dryConflict['conflicts'], 'code'), true), 'alias target conflict reported');
    $conflictCode = null;
    try {
        ReferenceImporter::import($bundle, $conflictPdo, 'merge');
    } catch (MigrationException $exception) {
        $conflictCode = $exception->errorCode;
        ok(is_array($exception->report), 'conflict exception carries report');
    }
    same('import_conflict', $conflictCode, 'unsafe conflict blocks import');
    same(0, (int) $conflictPdo->query('SELECT COUNT(*) FROM p_imports')->fetchColumn(), 'blocked import writes nothing');

    // Replace requires extra confirmation, preserves license, removes stale rows.
    $replacePath = sys_get_temp_dir() . '/menvora-php-conformance-' . bin2hex(random_bytes(6)) . '.sqlite';
    $tmpFiles[] = $replacePath;
    $replacePdo = new PDO('sqlite:' . $replacePath);
    $replacePdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    seedTargetAlice($replacePdo, 'LICENSE-REPLACE-TARGET');
    $replaceCode = null;
    try {
        ReferenceImporter::import($bundle, $replacePdo, 'replace');
    } catch (MigrationException $exception) {
        $replaceCode = $exception->errorCode;
    }
    same('replace_confirmation_required', $replaceCode, 'replace without confirmation rejected');
    $replaced = ReferenceImporter::import($bundle, $replacePdo, 'replace', ['confirmReplace' => true]);
    ok($replaced['applied'] === true, 'replace applies with confirmation');
    same('50000000000', $replaced['summary']['totalAvailable'], 'replace resets balances to bundle');
    same(2, $replaced['summary']['counts']['member_users'], 'replace resets members');
    $replacedAlice = array_values(array_filter(docs($replacePdo, 'member_users'), static fn (array $r): bool => ($r['email'] ?? '') === 'alice@example.test'));
    same('30000000-0000-4000-8000-000000000001', $replacedAlice[0]['id'], 'replace uses bundle ids');
    same(1, count(docs($replacePdo, 'model_aliases')), 'replace removes stale aliases');
    $license = $replacePdo->query("SELECT value FROM p_meta WHERE key = 'panel_license'")->fetchColumn();
    same('LICENSE-REPLACE-TARGET', $license, 'replace preserves target license');
    ok((int) $replacePdo->query('SELECT COUNT(*) FROM p_backups')->fetchColumn() === 1, 'replace stores pre-import backup');

    echo "PHP SDK + reference importer conformance passed ({$assertions} assertions)\n";
} catch (Throwable $exception) {
    fwrite(STDERR, 'PHP conformance failed: ' . $exception->getMessage() . "\n");
    exit(1);
} finally {
    foreach ($tmpFiles as $file) {
        if (is_file($file)) {
            @unlink($file);
        }
    }
}
