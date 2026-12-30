# Menvora Migration Contract

Public, versioned contract for migrating a Menvora panel tenant to a custom panel using the
**Bundle Migrasi** format `menvora-migration-bundle/1`.

## Contents

- [`docs/migration/spec-v1.md`](docs/migration/spec-v1.md) — full public specification: `.mvb` container, manifest/checksum, Argon2id + AES-256-GCM encryption, 30 entities and fields, merge/replace conflict rules, minimal import endpoint contract, retention and security.
- [`docs/migration/self-built-panel-guide.md`](docs/migration/self-built-panel-guide.md) — step-by-step developer guide for a Self-Built Custom Panel (pull model, dry-run, commit, go-live checklist).
- [`docs/migration/menvora-migration-bundle-v1.schema.json`](docs/migration/menvora-migration-bundle-v1.schema.json) — manifest JSON Schema (draft 2020-12); also served at `https://router.menvorainterasia.com/schemas/menvora-migration-bundle-v1.schema.json`.
- [`packages/migration-sdk-ts/README.md`](packages/migration-sdk-ts/README.md) — TypeScript reference SDK and importer.
- [`packages/migration-sdk-php/README.md`](packages/migration-sdk-php/README.md) — PHP reference SDK and importer.
- `apps/api/fixtures/migration-bundle-v1/` — golden fixture used by both SDKs' conformance tests.

## Pull model

The owner exports an encrypted bundle from Panel Hosted, downloads it, and uploads it to the
destination panel. Menvora never pushes to an arbitrary custom-panel URL. The owner passphrase
is never stored or recoverable.

## Conformance

Requires Node.js 20.3+, pnpm, PHP 8.1+ with `sodium`/`openssl`/`json` (and `pdo_sqlite` for the
PHP reference importer).

```bash
pnpm install
pnpm --filter @menvora-reseller/migration-sdk build
pnpm test:migration-conformance
```

## License

MIT for the reference SDK code; the specification is published for interoperability.
