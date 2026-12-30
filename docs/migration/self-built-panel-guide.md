# Panduan Pengembang Panel Custom Mandiri

Panduan singkat untuk tim yang membangun panel sendiri (bukan paket VPS/Hosting resmi) agar
bisa menerima migrasi dari Panel Hosted Menvora. Kontrak lengkap ada di
[`spec-v1.md`](./spec-v1.md); JSON Schema ada di
[`menvora-migration-bundle-v1.schema.json`](./menvora-migration-bundle-v1.schema.json).

## 1. Pahami model pull

1. Owner reseller mengekspor **Bundle Migrasi** terenkripsi passphrase dari Panel Hosted
   (UI/REST/MCP yang terautentikasi).
2. Owner mengunduh berkas `.mvb` (link unduhan sekali pakai, kedaluwarsa 15 menit).
3. Owner atau agen owner mengunggah berkas itu ke **panel Anda** dan menjalankan dry-run lalu
   commit impor di panel Anda.
4. Panel Hosted/Menvora **tidak pernah push** ke URL panel Anda, tidak memanggil callback, dan
   tidak menyimpan passphrase. Tidak ada langkah operator internal yang dibutuhkan.

Dalam mode ini, panel Anda adalah pemilik data tujuan: Anda yang memutuskan cara menyimpan
data, mengenkripsi ulang secret, dan mengamankan akses owner.

## 1.1 Format bundle dan enkripsi

- **Format versi**: `menvora-migration-bundle/1` dengan container `.mvb` (magic `MVBUNDL1`,
  header manifest JSON, payload terenkripsi per chunk, trailer checksum). Versi format wajib
  dinaikkan bila ada perubahan yang tidak kompatibel dan pembaca menjaga kompatibilitas minimal
  satu versi sebelumnya.
- **Isi**: manifest JSON (versi format, `migrationId`, waktu snapshot, versi aplikasi/schema,
  daftar tabel/berkas, jumlah baris, SHA-256 tiap bagian, checksum total), JSONL per tabel
  entitas, berkas aset branding, serta metadata domain/sumber. Bundle tidak memuat master key
  sumber.
- **Enkripsi**: kunci diturunkan dari passphrase owner memakai **Argon2id** dengan salt acak;
  payload dienkripsi **AES-256-GCM per chunk** (atau secretstream setara) dengan manifest dan
  checksum diautentikasi sebagai AAD. Passphrase tidak pernah disimpan, dicatat, atau dikirim;
  passphrase yang salah/manipulasi byte menolak seluruh bundle tanpa menulis data, dan
  passphrase yang hilang tidak dapat dipulihkan.
- **Secret**: secret yang dibutuhkan (TOTP, API key email, secret payment gateway, secret
  webhook, kredensial pusat) didekripsi saat ekspor dan hanya disimpan di dalam payload
  terenkripsi, lalu dienkripsi ulang dengan master key panel tujuan saat impor.

## 2. Siapkan sisi panel

- Sediakan endpoint impor minimal sesuai §7 `spec-v1.md`: buat sesi, upload chunk (resume),
  status, complete, dry-run, laporan, commit, cancel, backup.
- Autentikasi: sesi owner panel atau migration token khusus yang bisa dicabut, ber-expiry,
  disimpan hash, hanya ber-scope impor.
- Simpan data uang (`available_balance`, `amount`, `price_*`, `cost_*`, dll.) sebagai string
  desimal atau integer besar, jangan float.
- Siapkan tempat aman untuk secret yang dienkripsi ulang dengan master key panel Anda
  (TOTP, API key email, secret payment gateway, secret webhook, kredensial pusat) beserta AAD
  yang mengikat tenant dan baris.
- Siapkan backup pre-import dan mekanisme rollback atomik (satu transaksi DB + pembersihan
  berkas aset bila gagal). Retensi yang disarankan: bundle/sementara ≤24 jam atau segera
  setelah sukses, link unduhan 15 menit, backup 7 hari.

## 3. Alur impor langkah demi langkah

1. **Terima berkas**: buat sesi impor (`POST /migration/imports`), unggah `.mvb` per chunk
   idempoten (`PUT .../chunks/:index`), lalu `complete`. Jangan menyimpan berkas lebih lama
   dari yang diperlukan.
2. **Dekripsi + validasi**: panggil SDK (`decryptBundle`) atau implementasi Anda sendiri:
   verifikasi magic `MVBUNDL1`, header manifest terhadap JSON Schema, checksum/SHA-256 tiap
   part, JSONL, magic aset, invarian ledger, FK, hash kredensial, dan owner aktif. Gagal =
   tolak seluruh bundle tanpa menulis data.
3. **Dry-run wajib**: terima `{ passphrase, mode }`; jalankan pemeriksaan penuh dan
   rencanakan merge/replace terhadap data target. Kembalikan laporan berisi `ok`/`canCommit`,
   jumlah baris per entitas, daftar check, konflik (blocking/warning/info), rekonsiliasi
   wallet/ledger per member, aset, dan jumlah secret yang akan dienkripsi ulang. Jangan
   kembalikan passphrase, hash password, secret, atau baris data mentah.
4. **Tinjau laporan**: owner memutuskan. Konflik blocking pada mode `merge` harus
   diselesaikan di sumber atau dengan memilih `replace`. Mode `replace` wajib konfirmasi
   ekstra (`confirmReplace: true` atau `confirmation: "REPLACE"`).
5. **Commit atomik**: jalankan dalam satu transaksi; terapkan aturan merge/replace §8
   `spec-v1.md` (relink natural key aman, gabungkan wallet/ledger tanpa double-count,
   pertahankan data target di luar bundle untuk merge, backup + ganti data operasional untuk
   replace, jangan timpa lisensi panel target, lewati subdomain platform
   `<slug>.menvorainterasia.com`). Verifikasi ulang saldo = ledger dan FK di dalam transaksi;
   rollback penuh bila gagal.
6. **Tampilkan kode konfirmasi**: setelah commit sukses tampilkan
   `MVC1-` + 16 hex uppercase pertama `SHA-256("menvora-migration-confirm/1:" + migrationId.toLowerCase())`
   (atau `migrationId`). Owner memakai kode ini untuk menandai migrasi selesai di Panel Hosted
   dan memilih nasib panel lama. Panel Anda tidak perlu memanggil Panel Hosted.
7. **Idempotensi & bersih-bersih**: retry commit dengan `migrationId` sama harus mengembalikan
   hasil sebelumnya tanpa menggandakan data/saldo. Hapus bundle dan chunk sementara setelah
   sukses/kedaluwarsa; simpan backup pre-import maksimal 7 hari.

## 4. Memakai SDK referensi

### TypeScript

```bash
pnpm --filter @menvora-reseller/migration-sdk build
```

```ts
import {
  decryptBundle,
  dryRunExampleImport,
  importIntoExampleSchema,
  emptyExampleSchema,
} from "@menvora-reseller/migration-sdk";

const bundle = await decryptBundle(bytes, process.env.MENVORA_BUNDLE_PASSPHRASE!);
const report = dryRunExampleImport(bundle, emptyExampleSchema(), "merge");
if (report.canCommit) {
  const result = importIntoExampleSchema(bundle, null, "merge");
  // result.state adalah schema contoh JSON bertingkat; petakan ke schema panel Anda.
}
```

Reference importer CLI:

```bash
MENVORA_BUNDLE_PASSPHRASE='...' \
  pnpm --filter @menvora-reseller/migration-sdk reference-import -- \
  --bundle bundle.mvb --target panel.json --mode merge
```

### PHP

```php
require __DIR__ . '/vendor/autoload.php'; // atau autoload.php paket

use Menvora\Migration\Crypto;
use Menvora\Migration\ReferenceImporter;

$bundle = Crypto::decryptBundle(file_get_contents('bundle.mvb'), getenv('MENVORA_BUNDLE_PASSPHRASE'));
$report = ReferenceImporter::dryRun($bundle, $pdo, 'merge');
if ($report['ok']) {
    $result = ReferenceImporter::import($bundle, $pdo, 'merge');
    // $result['summary'] berisi ringkasan rekonsiliasi untuk verifikasi.
}
```

Reference importer CLI (SQLite):

```bash
MENVORA_BUNDLE_PASSPHRASE='...' \
  php bin/reference-import.php --bundle=bundle.mvb --target=panel.sqlite --mode=merge
```

Referensi schema contoh sengaja berbeda antar bahasa: TypeScript memakai dokumen JSON
bertingkat (member dengan wallet/ledger/apiKeys bersarang), PHP memakai SQLite relasional satu
tabel per entitas + blob aset. Keduanya adalah contoh pemetaan, bukan pengganti desain schema
panel Anda. Di produksi, validasi/whitelist field per entitas dan enkripsi ulang secret
mengikuti §5–§8 spesifikasi.

## 5. Menjalankan conformance

Dari root repo (membutuhkan Node.js + pnpm dan PHP >= 8.1 dengan ekstensi `sodium`,
`openssl`, `json`, `pdo_sqlite`, `bcmath`):

```bash
pnpm install --frozen-lockfile
pnpm --filter @menvora-reseller/migration-sdk build
pnpm --filter @menvora-reseller/migration-sdk typecheck
pnpm test:migration-conformance
```

`pnpm test:migration-conformance` menjalankan test SDK/reference importer TypeScript terhadap
golden fixture, test lintas bahasa (bundle buatan TypeScript dibaca/diimpor PHP dan bundle
buatan PHP dibaca TypeScript), serta test conformance PHP mandiri.

## 6. Checklist keamanan sebelum go-live

- [ ] Passphrase tidak pernah disimpan, di-log, atau dikembalikan di error/laporan.
- [ ] Bundle ditolak whole-file bila manifest/checksum/JSONL/aset/invarian ledger/FK gagal.
- [ ] Dry-run wajib; commit hanya setelah konfirmasi owner; replace minta konfirmasi ekstra.
- [ ] Secret dienkripsi ulang dengan master key target; plaintext bantu tidak pernah persisten.
- [ ] Laporan/audit hanya metadata; tidak ada PII mentah, hash password, atau secret.
- [ ] Bundle/chunk sementara dihapus ≤24 jam atau segera setelah sukses; backup ≤7 hari.
- [ ] Retry commit `migrationId` sama idempoten; kegagalan commit rollback penuh.
- [ ] Subdomain platform `<slug>.menvorainterasia.com` tidak diaktifkan sebagai domain panel
      tujuan; domain kustom diverifikasi ulang di panel Anda.
- [ ] Lisensi panel target tidak tertimpa data bundle.
