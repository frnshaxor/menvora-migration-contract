# Spesifikasi Publik Bundle Migrasi v1 (`menvora-migration-bundle/1`)

Dokumen ini adalah kontrak publik versioned untuk **Panel Custom Mandiri** yang ingin menerima
migrasi data dari Panel Hosted Menvora tanpa bergantung pada implementasi internal Menvora.
Perubahan yang tidak kompatibel wajib menaikkan `formatVersion`; pembaca sebaiknya tetap
mendukung minimal satu versi sebelumnya bila memungkinkan.

- JSON Schema manifest (draft 2020-12): [`menvora-migration-bundle-v1.schema.json`](./menvora-migration-bundle-v1.schema.json)
- Panduan langkah demi langkah: [`self-built-panel-guide.md`](./self-built-panel-guide.md)
- SDK referensi: TypeScript `@menvora-reseller/migration-sdk` dan PHP `menvora/migration-sdk`

## 1. Model pull (tidak ada push ke URL panel mandiri)

Migrasi selalu **pull**: owner reseller mengekspor Bundle Migrasi dari Panel Hosted melalui UI,
REST API, atau MCP yang terautentikasi, lalu mengunduh berkas `.mvb` terenkripsi dan
mengunggahnya sendiri ke panel tujuan. Panel Hosted/Menvora:

- tidak pernah melakukan push atau callback ke URL arbitrer milik panel mandiri;
- tidak membutuhkan akses jaringan masuk ke panel tujuan;
- tidak menyimpan passphrase owner dan tidak dapat memulihkannya bila owner lupa.

Panel mandiri cukup mengimplementasikan kontrak impor di §7 dan memakai SDK referensi atau
implementasi sendiri yang mengikuti spesifikasi ini.

## 2. Layout logis dan container `.mvb`

Representasi logis sebelum enkripsi:

```
manifest.json              # header manifest plaintext, diautentikasi sebagai AAD
tables/<entity>.jsonl      # satu part JSONL per entitas (30 entitas wajib ada)
assets/<nama-berkas>       # berkas branding PNG/WebP
```

Semua 30 entitas wajib memiliki part, termasuk entitas dengan 0 baris (berkas kosong).
Container `.mvb` (semua integer **big-endian**):

```
Offset  Isi
0       magic 8 byte: "MVBUNDL1"
8       uint32 headerLength
12      headerBytes: JSON kanonik manifest (UTF-8, tanpa whitespace, key terurut rekursif)
...     frame chunk berurutan (chunkCount buah)
```

Setiap frame chunk:

```
uint32 ciphertextLength   # sama dengan panjang plaintext chunk
byte[12] iv               # acak per chunk
byte[16] gcmTag
byte[ciphertextLength] ciphertext
```

Tidak boleh ada byte sisa setelah frame terakhir. Panjang chunk terakhir mengikuti sisa
`plaintextBytes`; `chunkCount = plaintextBytes === 0 ? 0 : ceil(plaintextBytes / chunkSize)`.

Payload plaintext diawali magic 8 byte `MVBPAYL1`, lalu tiap part dalam urutan manifest
(`entities` sesuai urutan array, lalu `assets`):

```
uint32 pathLength
uint64 contentLength
byte[pathLength] path        # UTF-8, mis. "tables/staff_users.jsonl"
byte[contentLength] content
```

### JSONL

- Satu objek JSON per baris, dipisahkan `\n`; newline terakhir opsional; baris kosong ditolak.
- Nilai uang/ukuran bigint ditulis sebagai string desimal (mis. `"35000000000"`); jangan float.
- Field `password_hash`, `totp_secret_enc`, `api_key_enc`, `secret_enc`, `key_hash`, `key_cipher`
  hanya berisi hash/terenkripsi. Master key sumber tidak pernah ikut.
- Payload terenkripsi dapat memuat field plaintext bantu untuk re-enkripsi di target:
  `staff_users.totp_secret`, `member_users.totp_secret`, `tenant_email_settings.api_key`,
  `tenant_payment_gateways.secrets` (objek string), `webhook_endpoints.secret`, dan
  `reseller_credentials.secret`. Field ini tidak boleh dicetak ke log/laporan dan harus
  dienkripsi ulang dengan master key target atau dibuang dengan aman.
- Tidak dimigrasikan: session login aktif, token reset password/verifikasi email, challenge 2FA
  sementara, job/berkas export lama, dan lisensi panel lama. Domain subdomain platform
  `<slug>.menvorainterasia.com` tidak boleh diaktifkan sebagai domain target.

## 3. Manifest

Field wajib (lihat JSON Schema untuk tipe/pattern/ranges):

| Field | Keterangan |
|---|---|
| `formatVersion` | tepat `menvora-migration-bundle/1` |
| `migrationId` | UUID identitas logis migrasi; dipakai untuk idempotensi impor |
| `createdAt` | timestamp ISO-8601 UTC |
| `source` | `app`, `appVersion`, `schemaVersion`, `tenantId` (UUID), `tenantSlug` |
| `metadata` | `sourcePanel` (`hosted`/`custom_vps`/`custom_laravel`/`custom_mandiri`), `primaryDomain`, `customDomains` (unik, tanpa `/`/`\`), `exportedBy`, `exportedAt`, opsional `sourceBaseUrl`, `notes` |
| `entities` | tepat 30 entri unik: `name`, `file` (`tables/<name>.jsonl`), `rowCount`, `byteSize`, `sha256` |
| `assets` | daftar aset: `id` (UUID), `kind` (`logo`/`favicon`/`og`/`other`), `file` (`assets/...`), `mime` (`image/png`/`image/webp`), `byteSize`, `sha256` |
| `rowCounts` | peta 30 entitas → jumlah baris; wajib sama dengan `entities[].rowCount` |
| `checksum` | `{ "algorithm": "sha256", "total": "<hex>" }` = SHA-256 konkatenasi byte semua part dalam urutan manifest (entities lalu assets) |
| `encryption` | `algorithm: "aes-256-gcm"`, `mode: "chunked-secretstream"`, `chunkSize` (1024–16777216, default 1048576), `chunkCount`, `plaintextBytes`, `kdf` |

`kdf` wajib: `algorithm: "argon2id"`, `salt` base64url tanpa padding 16 byte (22 karakter),
`memoryKiB` (8192–1048576, default 65536), `timeCost` (1–10, default 3), `parallelism`
(1–4, default 1), `keyLength: 32`. SDK referensi PHP mendukung `parallelism = 1` (default
exporter); pembaca lain sebaiknya mendukung seluruh rentang.

## 4. Kriptografi

- KDF: **Argon2id** dengan salt acak 16 byte per bundle; output 32 byte. Passphrase owner
  tidak pernah disimpan, dicetak, di-log, atau dikirim ke pihak lain.
- Cipher: **AES-256-GCM** per chunk; IV acak 12 byte per chunk; tag 16 byte.
- AAD setiap chunk:
  `"menvora-migration-bundle/1\0" || SHA-256(headerBytes) || uint32(chunkIndex)`.
  Mengubah manifest, checksum, KDF, daftar part, ciphertext, IV, tag, panjang frame, atau
  urutan chunk akan menggagalkan autentikasi.
- Dekripsi wajib fail-closed: kegagalan apa pun menolak bundle tanpa menulis data dan tanpa
  mengembalikan output parsial. Pesan error tidak boleh memuat passphrase, plaintext secret,
  ciphertext, atau baris data tenant.

## 5. Daftar entitas dan ekspektasi field

Nama entitas (urutan kanonik): `tenant_settings`, `tenant_branding`, `staff_users`,
`member_users`, `member_wallets`, `member_ledger_transactions`, `member_api_keys`,
`model_aliases`, `model_sell_prices`, `plans`, `plan_purchases`, `member_entitlements`,
`vouchers`, `voucher_redemptions`, `referral_rules`, `referral_rewards`, `announcements`,
`announcement_dismissals`, `assets`, `tenant_domains`, `webhook_endpoints`,
`webhook_deliveries`, `inbound_payment_webhooks`, `tenant_payment_gateways`,
`payment_transactions`, `tenant_email_settings`, `reseller_credentials`, `notifications`,
`request_logs`, `audit_logs`.

Tabel singleton (maksimal 1 baris): `tenant_settings`, `tenant_branding`, `referral_rules`,
`tenant_email_settings`. Semua baris memuat `tenant_id`; importer target boleh memetakan
`tenant_id` ke tenant target. Field penting per entitas:

| Entitas | Field utama / referensi | Catatan |
|---|---|---|
| `tenant_settings` | `tenant_id`, `locale`, `timezone`, `currency`, `turnstile_site_key`, `flags`, `created_at`, `updated_at` | singleton; `flags` objek |
| `tenant_branding` | `name`, `tagline`, `logo_asset_id`, `favicon_asset_id`, `og_asset_id`, `accent_token`, `theme_mode`, `email_from_name`, `legal_overrides`, `docs_overrides`, `social_links`, timestamp | singleton; FK ke `assets` (nullable) |
| `staff_users` | `id`, `email`, `password_hash`, `name`, `role` (`owner`/`staff`), `permissions`, `totp_secret_enc`, `totp_enabled`, `status`, `email_verified_at`, `last_login_at`, timestamp | natural key `email`; minimal 1 owner aktif; plaintext bantu `totp_secret` |
| `member_users` | `id`, `member_ref`, `email`, `password_hash`, `name`, `status`, `email_verified_at`, `referral_code`, `referred_by_member_id`, `turnstile_ok`, `totp_secret_enc`, `totp_enabled`, timestamp, `deleted_at` | natural key `email`/`member_ref`/`referral_code`; FK self `referred_by_member_id`; plaintext bantu `totp_secret` |
| `member_wallets` | `id`, `member_id`, `available_balance`, `reserved_balance`, `version`, timestamp | satu wallet per member; nilai string bigint; invarian §6 |
| `member_ledger_transactions` | `id`, `member_id`, `type`, `amount`, `reserved_delta`, `balance_after`, `reserved_after`, `wallet_version`, `reference_type`, `reference_id`, `idempotency_key`, `metadata`, `created_at` | append-only; urutan baris menentukan saldo berjalan; wajib punya wallet |
| `member_api_keys` | `id`, `member_id`, `name`, `prefix`, `key_suffix`, `key_hash`, `key_cipher`, `status`, `spending_limit`, `spending_used`, `rate_limit_rpm`, `rate_limit_concurrency`, `allowed_model_ids`, `last_used_at`, `created_at`, `revoked_at` | natural key `prefix`/`key_hash`; `allowed_model_ids` array UUID/alias |
| `model_aliases` | `id`, `alias`, `target_public_model_id`, `display_name`, `description`, `enabled`, `published_to_menvora`, `sort_order`, timestamp | natural key `alias`; bentrok aman hanya bila target model sama |
| `model_sell_prices` | `id`, `model_public_id`, `price_idr_mikro_sen`, `markup_percent`, `enabled`, `updated_by`, timestamp | natural key `model_public_id`; `updated_by` → `staff_users` |
| `plans` | `id`, `code`, `name`, `description`, `kind`, `duration_hours`, `price_idr_mikro_sen`, `credit_amount`, `bonus_amount`, `allowed_model_ids`, `rpm_limit`, `concurrency_limit`, `fair_use_note`, `enabled`, `sort_order`, `created_by`, timestamp | natural key `code`; `created_by` → `staff_users` |
| `plan_purchases` | `id`, `plan_id`, `member_id`, `price_idr_mikro_sen`, `credit_amount`, `status`, `payment_ref`, `idempotency_key`, `starts_at`, `expires_at`, `cancelled_at`, `created_at` | FK `plans`, `member_users`; natural key pasangan member + `idempotency_key` |
| `member_entitlements` | `id`, `member_id`, `plan_id`, `starts_at`, `expires_at`, `revoked_at`, `paused_at`, `paused_ms`, `allowed_model_ids`, `rpm_limit`, `concurrency_limit`, timestamp | FK `member_users`, `plans`; satu entitlement aktif per member pada target |
| `vouchers` | `id`, `code_hash`, `code_prefix`, `code_last4`, `type`, `amount`, `bonus_amount`, `max_redemptions`, `redemptions`, `per_member_limit`, `expires_at`, `status`, `created_by`, `note`, timestamp | natural key `code_hash`; konfigurasi harus sama untuk merge |
| `voucher_redemptions` | `id`, `voucher_id`, `member_id`, `amount`, `bonus`, `idempotency_key`, `created_at` | FK `vouchers`, `member_users`; idempotensi voucher+member+key |
| `referral_rules` | `tenant_id`, `enabled`, `referrer_reward_type`, `referrer_reward_value`, `referee_reward_type`, `referee_reward_value`, `min_topup_idr_mikro_sen`, `max_rewards`, `expires_at`, `updated_by`, timestamp | singleton |
| `referral_rewards` | `id`, `referrer_member_id`, `referee_member_id`, `trigger_type`, `reference_id`, `reward_type`, `amount`, `referrer_amount`, `referee_amount`, `status`, `vest_at`, `created_at` | FK `member_users`; first_topup unik per referee |
| `announcements` | `id`, `title`, `slug`, `body_md`, `banner_enabled`, `starts_at`, `ends_at`, `target_type`, `target_ids`, `published`, `created_by`, timestamp | natural key `slug`; `target_ids` array |
| `announcement_dismissals` | `id`, `announcement_id`, `member_id`, `dismissed_at` | FK `announcements`, `member_users`; unik announcement+member |
| `assets` | `id`, `kind`, `path`, `mime`, `byte_size`, `sha256`, `uploaded_by`, `created_at` | metadata berkas; byte aset ada di part `assets/*` manifest; cocokkan sha256/ukuran/mime |
| `tenant_domains` | `id`, `hostname`, `kind`, `is_primary`, `verification_token_hash`, `verification_token`, `verified_at`, `tls_status`, timestamp | natural key `hostname`; subdomain platform `.menvorainterasia.com` dilewati |
| `webhook_endpoints` | `id`, `url`, `secret_enc`, `description`, `events`, `enabled`, `created_by`, timestamp | plaintext bantu `secret`; `events` array |
| `webhook_deliveries` | `id`, `endpoint_id`, `event`, `payload`, `idempotency_key`, `status`, `attempts`, `next_attempt_at`, `last_status`, `last_error`, `response_body_excerpt`, `created_at`, `delivered_at` | FK `webhook_endpoints`; unik endpoint+idempotency |
| `inbound_payment_webhooks` | `id`, `gateway`, `event_id`, `raw_hash`, `payload`, `status`, `processed_at`, `error`, `created_at` | unik gateway+event_id |
| `tenant_payment_gateways` | `id`, `provider`, `enabled`, `public_config`, `secret_enc`, `webhook_token`, `created_by`, timestamp | natural key `provider`; plaintext bantu `secrets`; token webhook unik |
| `payment_transactions` | `id`, `member_id`, `provider`, `order_id`, `provider_transaction_id`, `amount_mikro_sen`, `payable_mikro_sen`, `fee_mikro_sen`, `currency`, `status`, `qr_string`, `qr_url`, `redirect_url`, `expires_at`, `paid_at`, `last_checked_at`, `metadata`, `idempotency_key`, timestamp | FK `member_users`; natural key `order_id`; idempotensi member+key |
| `tenant_email_settings` | `tenant_id`, `provider`, `enabled`, `api_key_enc`, `api_key_hint`, `from_address`, `domain`, `domain_status`, `verified_at`, `last_checked_at`, `last_error`, `updated_by`, timestamp | singleton; plaintext bantu `api_key` |
| `reseller_credentials` | `id`, `kind`, `secret_enc`, `key_hint`, `created_by`, timestamp | natural key `kind`; plaintext bantu `secret` |
| `notifications` | `id`, `member_id`, `title`, `body`, `type`, `read_at`, `created_at` | FK `member_users` nullable |
| `request_logs` | `id`, `request_id`, `member_id`, `member_key_id`, `model_alias`, `target_model`, `input_tokens`, `output_tokens`, `cost_member`, `cost_reseller`, `funding_source`, `status`, `upstream_ref`, `created_at` | FK `member_users`/`member_api_keys` nullable; natural key `request_id` |
| `audit_logs` | `id`, `actor_type`, `actor_id`, `action`, `target_type`, `target_id`, `metadata`, `ip`, `user_agent`, `created_at` | metadata saja; jangan log PII mentah/secret |

## 6. Validasi dan invarian

Sebelum data dipakai, pembaca wajib memverifikasi:

1. manifest valid terhadap JSON Schema + aturan semantik (`formatVersion`, `rowCounts` konsisten,
   salt 16 byte, `chunkCount` konsisten, daftar 30 entitas lengkap);
2. set part tepat sama dengan manifest (tidak ada part hilang/ekstra);
3. `byteSize` dan `sha256` tiap part, serta `checksum.total`;
4. JSONL valid dan jumlah baris cocok;
5. magic bytes aset PNG/WebP sesuai `mime` dan checksum/ukuran baris `assets` cocok manifest;
6. invarian ledger per member:
   - `available_balance = Σ amount` seluruh ledger member;
   - `reserved_balance = Σ reserved_delta` seluruh ledger member;
   - `version = jumlah baris ledger member`;
   - saldo berjalan (`available`, `reserved`) tidak pernah negatif;
   - setiap baris `balance_after`, `reserved_after`, `wallet_version` cocok dengan akumulasi
     berjalan; baris ledger wajib memiliki wallet;
7. minimal satu `staff_users` aktif dengan `role = "owner"`;
8. hash kredensial dikenali (`$argon2id$`/`$argon2i$`/`$argon2d$`/`$2a$`/`$2b$`/`$2y$`
   untuk password; SHA-256 hex 64 untuk `member_api_keys.key_hash`), prefix/suffix tersedia;
9. referensi FK valid di dalam bundle; natural key tidak ganda.

## 7. Kontrak minimal endpoint impor (referensi untuk panel mandiri)

Panel mandiri menentukan base path dan mekanisme autentikasinya sendiri. Kontrak minimum yang
disarankan agar perilakunya seragam (contoh path relatif terhadap origin panel):

| Operasi | Endpoint referensi | Perilaku minimum |
|---|---|---|
| Buat sesi | `POST /migration/imports` | body opsional `{ migrationId?, filename? }`; buat sesi `uploading`; idempoten per `migrationId`; kembalikan `id` + status |
| Upload chunk | `PUT /migration/imports/:id/chunks/:index` | body biner (`application/octet-stream`); idempoten per index; dukung resume/status |
| Status | `GET /migration/imports/:id/status` | progres chunk, status, `nextChunkIndex`, ukuran |
| Selesai upload | `POST /migration/imports/:id/complete` | gabung chunk, verifikasi magic/header manifest tanpa data operasional |
| Dry-run | `POST /migration/imports/:id/dry-run` | body `{ passphrase, mode: "merge"\|"replace" }`; dekripsi + validasi penuh tanpa menulis data; simpan laporan |
| Laporan | `GET /migration/imports/:id/report` | laporan dry-run tersimpan tanpa passphrase/secret/baris mentah |
| Commit | `POST /migration/imports/:id/commit` | body `{ passphrase, mode, confirmReplace?: true }` atau `confirmation: "REPLACE"`; atomik, rollback penuh bila verifikasi gagal; idempoten per `migrationId` |
| Cancel | `POST /migration/imports/:id/cancel` | batalkan sesi, bersihkan chunk/bundle sementara |
| Backup | `GET /migration/imports/:id/backup` | metadata backup pre-import (retensi 7 hari) |
| Rollback | `POST /migration/imports/:id/rollback` | opsional; pulihkan backup pre-import untuk impor `committed` selama retensi 7 hari, atomik dan teraudit |

Autentikasi yang disarankan: sesi owner panel atau migration token khusus yang bisa dicabut,
ber-expiry, disimpan hash, dan hanya ber-scope impor (tidak membuka akses lain). Status impor
referensi: `uploading → uploaded → dry_run_running → dry_run_ready → committing → committed`
(`failed`/`rolled_back`/`cancelled` bila gagal). Dry-run wajib sebelum commit; commit hanya
setelah konfirmasi eksplisit owner. Jangan pernah menyimpan passphrase, plaintext secret, atau
baris data mentah di laporan/log.

### 7.1 Migration token (implementasi referensi Panel Custom VPS)

- Manajemen token hanya untuk **sesi owner** (bukan migration token):
  `GET /migration/tokens` (metadata tanpa hash), `POST /migration/tokens`
  `{ name, expiresInHours?: 1..720 }` (token `mig_...` tampil sekali), dan
  `POST /migration/tokens/:id/revoke`.
- Token disimpan sebagai hash SHA-256, punya expiry, dapat dicabut, ber-scope `import`, dan
  hanya diterima pada `/migration/imports*` dan `/mcp` (header `Authorization: Bearer <token>`
  atau `X-Migration-Token`). Token tidak dapat membuka API panel lain atau mengelola token.
- Audit mencatat aktor sesi/token (`actorVia`, `tokenId`) tanpa nilai token/passphrase.

### 7.2 MCP remote (Streamable HTTP JSON-RPC)

Panel Custom VPS menyediakan `POST /mcp` (JSON-RPC 2.0, `application/json`; notifikasi
dijawab HTTP 202). Metode: `initialize`, `ping`, `tools/list`, `tools/call`,
`notifications/initialized`. Autentikasi memakai migration token (opsional sesi owner dengan
CSRF), body dibatasi (default 256 KiB; dapat diatur `MIGRATION_MCP_BODY_LIMIT_BYTES`), dan rate
limit per token (default 60/menit; `MIGRATION_MCP_RATE_LIMIT_PER_MINUTE`).

Tool: `migration_list_imports`, `migration_get_import_status`, `migration_get_report`,
`migration_dry_run`, `migration_commit`, `migration_cancel`. Unggahan bundle tetap lewat REST
chunk/UI/CLI — MCP tidak menerima binary inline. `initialize` mengembalikan `instructions`
lengkap beserta daftar tool dan contoh panggilan; tool description juga memuat contoh argumen.
Semua tool call diaudit (`migration.mcp_tool_called`) dengan metadata tool/importId/aktor tanpa
token, passphrase, atau isi bundle. Error JSON-RPC memakai kode standar (`-32700`, `-32600`,
`-32601`, `-32602`, `-32603`); kegagalan tool dikembalikan sebagai `isError: true` dengan
`error.code` yang jelas.

Contoh panggilan:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agent","version":"1.0.0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"migration_dry_run","arguments":{"importId":"<uuid>","passphrase":"<owner passphrase>","mode":"merge"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
```

Setelah commit sukses, panel tujuan menampilkan kode konfirmasi deterministik:

```
MVC1- + 16 karakter hex uppercase pertama dari
SHA-256("menvora-migration-confirm/1:" + migrationId.toLowerCase())
```

Owner memakai kode tersebut (atau `migrationId`) untuk menandai migrasi selesai di panel lama
dan memilih nasib panel lama; tidak ada callback otomatis ke panel tujuan.

## 8. Semantik konflik: `merge` vs `replace`

### `merge` (default)

- Baris dengan UUID sama diperbarui; data target yang tidak ada di bundle dipertahankan.
- Natural key aman dicocokkan dan FK diarahkan ulang ke ID target:
  email staf/member, `member_ref`, `referral_code`, `prefix`/`key_hash` API key dengan
  konfigurasi sama, `alias` dengan target model sama, `model_public_id` harga jual, kode plan,
  `member_id` entitlement, `code_hash` voucher dengan konfigurasi sama, idempotency
  purchase/redemption/reward/payment, slug announcement, hostname domain, sha256 aset,
  `provider` payment gateway, `kind` kredensial, `request_id` request log, dan pasangan
  endpoint+idempotency delivery.
- Bentrok tidak aman **menggagalkan dry-run** (blocking) dengan laporan yang bisa dibaca:
  mis. `staff_email_conflict`, `member_natural_key_conflict`, `alias_target_conflict`,
  `voucher_config_conflict`, `api_key_conflict`, `plan_code_conflict`,
  `plan_purchase_conflict`, `payment_order_conflict`, `domain_conflict`,
  `payment_gateway_token_conflict`, `credential_kind_conflict`, `natural_key_ambiguous`,
  `member_mapping_collision`, `duplicate_natural_key`, `foreign_key_missing`,
  `credential_hash_incompatible`, `secret_incompatible`, `asset_checksum_mismatch`,
  `balance_ledger_mismatch`, `negative_balance`.
- Wallet/ledger member yang sudah ada di target digabung tanpa double-count: baris ledger
  dicocokkan berdasarkan ID lalu `idempotency_key`; baris baru dihitung ulang
  `balance_after`/`reserved_after`/`wallet_version`; hasil akhir wajib memenuhi
  `wallet = Σ ledger` dan saldo non-negatif. Target wallet yang tidak konsisten dengan ledger-nya
  menggagalkan dry-run (`target_ledger_inconsistent`).
- Owner bootstrap target yang tidak ada di bundle diganti owner/staff dari bundle; data target
  lain di luar bundle dipertahankan.

### `replace`

- Wajib konfirmasi ekstra (`confirmReplace: true` atau `confirmation: "REPLACE"`).
- Buat backup target lebih dulu (disarankan terenkripsi, retensi 7 hari); backup memuat data
  operasional sebelum diganti.
- Ganti seluruh data operasional tenant dengan isi bundle; lisensi panel target dan metadata
  migrasi tidak ditimpa. Subdomain platform `<slug>.menvorainterasia.com` dilewati.
- Commit berjalan atomik; kegagalan verifikasi pasca-tulis me-rollback penuh ke backup.

### Idempotensi dan atomisitas

Retry commit dengan `migrationId` sama harus mengembalikan hasil sebelumnya tanpa menggandakan
baris, saldo, atau aset. Seluruh penulisan data operasional + verifikasi berjalan dalam satu
transaksi; tidak boleh ada keadaan setengah terisi.

## 9. Retensi dan keamanan

- Bundle dan berkas sementara dihapus otomatis: link unduhan sekali pakai kedaluwarsa 15 menit;
  bundle dihapus paling lambat 24 jam atau segera setelah impor sukses.
- Backup pre-import dihapus otomatis setelah 7 hari.
- Passphrase tidak pernah disimpan/di-log dan tidak dapat dipulihkan; passphrase hilang berarti
  owner harus mengekspor ulang.
- Secret (TOTP staf/member, API key email, secret payment gateway, secret webhook, kredensial
  pusat) dienkripsi ulang dengan master key target dan AAD yang mengikat tenant+baris; jangan
  pernah mencetak secret/plaintext ke log, response, laporan, atau audit.
- Password hash dan API key hash dipertahankan agar login/API key lama tetap berlaku.
- Gunakan TLS untuk semua transfer, batasi akses berkas sementara, dan catat audit hanya
  metadata (job id, aktor, mode, jumlah baris, hasil verifikasi, pilihan nasib panel lama).
- Dry-run wajib dan laporan tidak boleh memuat passphrase, hash password, secret, atau baris
  data mentah.

## 10. SDK referensi dan conformance

- TypeScript: `@menvora-reseller/migration-sdk` — dekripsi/validasi/akses entitas, helper
  dry-run/merge/replace, reference importer ke schema contoh JSON bertingkat, CLI.
- PHP: `menvora/migration-sdk` — dekripsi/validasi/akses entitas, helper dry-run/merge/replace,
  reference importer ke schema contoh SQLite relasional, CLI. Membutuhkan PHP >= 8.1 dengan
  ekstensi `sodium`, `openssl`, `json` (dan `pdo_sqlite` untuk reference importer; `bcmath`
  disarankan untuk penjumlahan ledger besar).
- Conformance dijalankan terhadap golden fixture yang sama untuk kedua bahasa, termasuk
  pertukaran bundle lintas bahasa (bundle buatan TypeScript dibaca PHP dan sebaliknya).
  Perintah dari root repo: `pnpm test:migration-conformance`.
