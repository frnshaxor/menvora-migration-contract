# menvora/migration-sdk (PHP)

SDK referensi publik PHP untuk `menvora-migration-bundle/1` (Panel Custom Mandiri). Tanpa
dependensi Composer wajib; cukup PHP >= 8.1 dengan ekstensi `sodium`, `openssl`, dan `json`.
Reference importer SQLite membutuhkan `pdo_sqlite`; `bcmath` disarankan untuk penjumlahan
ledger besar.

## Fitur

- `Crypto::decryptBundle($bytes, $passphrase)` — dekripsi Argon2id + AES-256-GCM per chunk
  dengan AAD manifest, parse payload `MVBPAYL1`, lalu validasi penuh sebelum mengembalikan
  `DecryptedBundle`.
- `Manifest::validate($manifest)` + `JsonSchemaValidator::validate($manifest)` — validasi
  terhadap JSON Schema manifest yang disertakan dan aturan semantik.
- `DecryptedBundle::table($entity)`, `tables()`, `asset($id)`, `assets()`, `manifest()` —
  akses data per entitas/aset.
- `ReferenceImporter::dryRun()`, `import()`, `summary()` — helper dry-run/merge/replace ke
  schema contoh SQLite relasional (`example-php-panel/1`: satu tabel per entitas, blob aset,
  metadata impor/backup, dan idempotensi `migrationId`).
- `Crypto::encryptBundle()` / `Fixture::buildBundleFromDirectory()` — membangun bundle untuk
  test lintas bahasa.

## Pemakaian

```php
require __DIR__ . '/vendor/autoload.php'; // atau autoload.php paket ini

use Menvora\Migration\Crypto;
use Menvora\Migration\ReferenceImporter;

$bundle = Crypto::decryptBundle(file_get_contents('bundle.mvb'), getenv('MENVORA_BUNDLE_PASSPHRASE'));
$members = $bundle->table('member_users');
$logo = $bundle->asset('00000000-0000-4000-8000-00000000c001');

$pdo = new PDO('sqlite:panel.sqlite');
$report = ReferenceImporter::dryRun($bundle, $pdo, 'merge');
if ($report['ok']) {
    $result = ReferenceImporter::import($bundle, $pdo, 'merge');
    $summary = $result['summary'];
}
```

Mode `replace` membutuhkan `['confirmReplace' => true]` atau `['confirmation' => 'REPLACE']`.
Reference importer menyimpan backup pre-import di SQLite, mempertahankan lisensi panel target
(`p_meta.panel_license`), melewati subdomain platform, dan tidak menyimpan field plaintext
bantu (`totp_secret`, `api_key`, `secrets`, `secret`).

Catatan kompatibilitas: KDF Argon2id PHP (`sodium_crypto_pwhash`) mendukung
`parallelism = 1`, yaitu nilai default eksporter. Bundle dengan `parallelism > 1` ditolak
dengan error yang jelas.

## CLI

```bash
# dry-run / import ke schema contoh SQLite
MENVORA_BUNDLE_PASSPHRASE='...' php bin/reference-import.php \
  --bundle=bundle.mvb --target=panel.sqlite --mode=merge [--dry-run] [--confirm-replace]

# verifikasi/dekripsi tanpa impor
MENVORA_BUNDLE_PASSPHRASE='...' php bin/verify-bundle.php --bundle=bundle.mvb

# membangun bundle dari fixture (untuk conformance lintas bahasa)
MENVORA_BUNDLE_PASSPHRASE='...' php bin/build-bundle.php \
  --fixture-dir=<dir> --out=bundle.mvb [--fast-kdf] [--chunk-size=4096]
```

Passphrase dibaca dari environment variable `MENVORA_BUNDLE_PASSPHRASE` (atau
`--passphrase-env=NAME`), tidak pernah dari argumen posisi/log.

## Conformance

```bash
php tests/conformance.php
```

Test mandiri ini memakai golden fixture yang sama dengan SDK TypeScript dan memeriksa JSON
Schema, checksum, invarian ledger, negatif passphrase/tamper, dry-run, merge, replace,
konflik alias, relink natural key, rekonsiliasi wallet/ledger, dan idempotensi. Test lintas
bahasa (bundle TypeScript dibaca PHP dan sebaliknya) dijalankan oleh
`pnpm test:migration-conformance` dari root repo.
