# @menvora-reseller/migration-sdk (TypeScript)

SDK referensi publik untuk `menvora-migration-bundle/1` (Panel Custom Mandiri). Fitur:

- dekripsi `.mvb` dengan passphrase owner (Argon2id + AES-256-GCM per chunk, AAD manifest);
- validasi manifest terhadap JSON Schema draft 2020-12 + aturan semantik, checksum/SHA-256,
  JSONL, magic aset, invarian wallet = ledger, dan referensi FK;
- akses data per entitas (`bundle.tables[entity]`, `bundleTableRows(bundle, entity)`,
  `bundle.assets.get(id)`);
- helper dry-run/merge/replace untuk schema contoh JSON bertingkat (`example-ts-panel/1`);
- reference importer CLI dan helper build bundle dari golden fixture untuk conformance.

## Instalasi & build

```bash
pnpm install
pnpm --filter @menvora-reseller/migration-sdk build
pnpm --filter @menvora-reseller/migration-sdk typecheck
pnpm --filter @menvora-reseller/migration-sdk test
```

## Pemakaian

```ts
import {
  decryptBundle,
  validateManifest,
  validateManifestJsonSchema,
  bundleTableRows,
  dryRunExampleImport,
  importIntoExampleSchema,
  emptyExampleSchema,
} from "@menvora-reseller/migration-sdk";

const bundle = await decryptBundle(await readFile("bundle.mvb"), passphrase);
console.log(validateManifest(bundle.manifest).ok, validateManifestJsonSchema(bundle.manifest).ok);
const members = bundleTableRows(bundle, "member_users");

const report = dryRunExampleImport(bundle, emptyExampleSchema(), "merge");
if (report.canCommit) {
  const { state, report } = importIntoExampleSchema(bundle, null, "merge");
  // `state` memakai schema contoh bertingkat (member → wallet/ledger/apiKeys).
}
```

Untuk mode `replace`, sertakan `{ confirmReplace: true }` atau `{ confirmation: "REPLACE" }`.
Helper importer tidak pernah menyimpan field plaintext bantu (`totp_secret`, `api_key`,
`secrets`, `secret`); field `*_enc` diteruskan dan jumlah secret untuk dienkripsi ulang
dilaporkan. Untuk produksi, enkripsi ulang secret dengan master key panel Anda.

## CLI

```bash
# import ke schema contoh JSON (mode merge/replace, dry-run opsional)
MENVORA_BUNDLE_PASSPHRASE='...' pnpm --filter @menvora-reseller/migration-sdk reference-import -- \
  --bundle bundle.mvb --target panel.json --mode merge [--dry-run] [--confirm-replace]

# validasi fixture, inspeksi bundle, atau build bundle fixture
pnpm --filter @menvora-reseller/migration-sdk exec tsx src/cli.ts validate --fixture-dir <dir>
MENVORA_BUNDLE_PASSPHRASE='...' pnpm --filter @menvora-reseller/migration-sdk exec tsx src/cli.ts inspect --bundle bundle.mvb
MENVORA_BUNDLE_PASSPHRASE='...' pnpm --filter @menvora-reseller/migration-sdk exec tsx src/cli.ts build \
  --fixture-dir <dir> --out bundle.mvb [--fast-kdf] [--chunk-size 4096]
```

Passphrase dibaca dari environment variable `MENVORA_BUNDLE_PASSPHRASE` (atau
`--passphrase-env NAME`) agar tidak muncul di daftar proses.

## Schema contoh dan conformance

Reference importer memetakan bundle ke `example-ts-panel/1` — dokumen JSON bertingkat dengan
koleksi camelCase, member bersarang (wallet/ledger/apiKeys), aset berisi base64, dan metadata
`appliedMigrationIds` untuk idempotensi. Ini contoh pemetaan; schema panel Anda bebas berbeda.

Test (`tests/conformance.test.ts`) mencakup golden fixture, validasi JSON Schema, negatif
passphrase/tamper, merge/replace/konflik/idempotensi, serta pertukaran bundle lintas bahasa
dengan SDK PHP. Jalankan dari root repo: `pnpm test:migration-conformance`.
