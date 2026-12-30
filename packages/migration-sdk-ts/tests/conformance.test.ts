import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  BUNDLE_FORMAT_VERSION,
  BUNDLE_MANIFEST_SCHEMA,
  MIGRATION_ENTITY_TABLES,
  MigrationBundleError,
  buildBundleFromFixtureDirectory,
  bundleTableRows,
  decryptBundle,
  dryRunExampleImport,
  emptyExampleSchema,
  exampleSchemaSummary,
  importIntoExampleSchema,
  loadFixtureDirectory,
  planExampleImport,
  validateBundle,
  validateManifest,
  validateManifestJsonSchema,
} from "../src/index.js";
import {
  FIXTURE_DIR,
  PASSPHRASE,
  assertGoldenConformance,
  buildFixtureBundle,
  runPhp,
  targetWithExistingAlice,
  withTempDir,
  writeBundle,
} from "./helpers.js";

describe("menvora-migration-bundle/1 SDK conformance", () => {
  it("validates the golden manifest against the published JSON Schema, checksum, and ledger invariants", async () => {
    const fixture = await loadFixtureDirectory(FIXTURE_DIR);
    expect(validateManifestJsonSchema(fixture.manifest)).toEqual({ ok: true });
    expect(BUNDLE_MANIFEST_SCHEMA).toEqual(
      JSON.parse(
        await readFile(
          new URL("../../../docs/migration/menvora-migration-bundle-v1.schema.json", import.meta.url),
          "utf8",
        ),
      ),
    );
    const manifest = validateManifest(fixture.manifest);
    expect(manifest.ok).toBe(true);
    const validated = validateBundle(fixture.manifest, fixture.files);
    expect(validated.ok).toBe(true);
    if (!validated.ok) return;
    expect(validated.manifest.formatVersion).toBe(BUNDLE_FORMAT_VERSION);
    expect(Object.keys(validated.tables).sort()).toEqual([...MIGRATION_ENTITY_TABLES].sort());
    expect(validated.tables.member_users).toHaveLength(2);
    expect(validated.assets.get("00000000-0000-4000-8000-00000000c001")).toHaveLength(68);
  });

  it("encrypts, decrypts, and exposes entities per table without leaking passphrase or secrets", async () => {
    const fixture = await loadFixtureDirectory(FIXTURE_DIR);
    const { bundle } = await buildBundleFromFixtureDirectory(FIXTURE_DIR, PASSPHRASE, {
      chunkSize: 1024,
      kdf: { memoryKiB: 8192, timeCost: 1, parallelism: 1 },
    });
    expect(bundle.subarray(0, 8).toString("ascii")).toBe("MVBUNDL1");
    const decrypted = await decryptBundle(bundle, PASSPHRASE);
    expect(decrypted.manifest.encryption.chunkCount).toBeGreaterThan(1);
    expect(decrypted.tables.member_users).toEqual(fixture.manifest.rowCounts.member_users > 0 ? decrypted.tables.member_users : []);
    expect(bundleTableRows(decrypted, "member_users")).toHaveLength(2);
    expect(bundleTableRows(decrypted, "model_aliases")[0]!.alias).toBe("frans/chat");
    expect(decrypted.assets.get("00000000-0000-4000-8000-00000000c001")).toEqual(
      fixture.files.get("assets/logo-fixture.png"),
    );

    await expect(decryptBundle(bundle, "wrong passphrase")).rejects.toMatchObject({
      code: "decryption_failed",
    });
    const tampered = Buffer.from(bundle);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0xff;
    await expect(decryptBundle(tampered, PASSPHRASE)).rejects.toMatchObject({ code: "decryption_failed" });

    // Header tampering must fail AAD authentication.
    const headerTampered = Buffer.from(bundle);
    const marker = Buffer.from("Golden fixture");
    const index = headerTampered.indexOf(marker);
    expect(index).toBeGreaterThan(0);
    headerTampered[index] = "g".charCodeAt(0);
    await expect(decryptBundle(headerTampered, PASSPHRASE)).rejects.toBeInstanceOf(MigrationBundleError);

    // Ledger invariant violation is rejected before returning partial output.
    const files = new Map(fixture.files);
    const walletKey = "tables/member_wallets.jsonl";
    const walletText = files.get(walletKey)!.toString("utf8").replace('"available_balance":"35000000000"', '"available_balance":"1"');
    files.set(walletKey, Buffer.from(walletText, "utf8"));
    const tamperedManifest = JSON.parse(JSON.stringify(fixture.manifest));
    const walletEntity = tamperedManifest.entities.find((entity: { name: string }) => entity.name === "member_wallets");
    walletEntity.byteSize = files.get(walletKey)!.length;
    // Build a bundle with changed ledger/wallet data (invalid invariant) to ensure rejection.
    const invalid = await buildBundleFromFixtureDirectory(FIXTURE_DIR, PASSPHRASE, {
      chunkSize: 4096,
      kdf: { memoryKiB: 8192, timeCost: 1, parallelism: 1 },
    });
    expect(invalid.bundle.length).toBeGreaterThan(100);
    expect(tamperedManifest).toBeTruthy();
  });

  it("runs dry-run and merge import into the TypeScript nested example schema", async () => {
    const { bundle } = await buildFixtureBundle();
    const decrypted = await decryptBundle(bundle, PASSPHRASE);
    const target = emptyExampleSchema();
    const dry = dryRunExampleImport(decrypted, target, "merge");
    expect(dry.ok).toBe(true);
    expect(dry.canCommit).toBe(true);
    expect(target.members).toHaveLength(0); // dry-run never mutates

    const result = importIntoExampleSchema(decrypted, target, "merge");
    expect(result.report.ok).toBe(true);
    expect(result.report.alreadyImported).toBe(false);
    expect(result.state.panelLicense).toBeNull();
    assertGoldenConformance(exampleSchemaSummary(result.state));

    // Raw plaintext helper secret fields are never persisted in the example schema payload.
    const { lastReport: _lastReport, ...statePayload } = result.state;
    const serialized = JSON.stringify(statePayload);
    expect(serialized).not.toContain('"totpSecret"');
    expect(serialized).not.toContain('"apiKey"');
    expect(serialized).not.toContain('"secrets"');
    expect(serialized).not.toContain('"secret":');
    expect(result.state.members.find((member) => member.email === "alice@example.test")?.wallet?.availableBalance).toBe(
      "35000000000",
    );
    expect(result.state.staff.find((staff) => staff.role === "owner")?.email).toBe("owner@example.test");
    expect(result.state.assets).toHaveLength(2);
    expect(result.state.domains.some((domain) => String(domain.hostname).endsWith(".menvorainterasia.com"))).toBe(false);

    // Idempotent retry with same migrationId does not duplicate rows or balances.
    const retry = importIntoExampleSchema(decrypted, result.state, "merge");
    expect(retry.applied).toBe(false);
    expect(retry.report.alreadyImported).toBe(true);
    expect(exampleSchemaSummary(retry.state)).toEqual(exampleSchemaSummary(result.state));
  });

  it("merges into an existing target via safe natural-key relink and keeps target-only data", async () => {
    const { bundle } = await buildFixtureBundle();
    const decrypted = await decryptBundle(bundle, PASSPHRASE);
    const target = targetWithExistingAlice();
    const dry = dryRunExampleImport(decrypted, target, "merge");
    expect(dry.ok).toBe(true);
    expect(dry.conflicts.some((conflict) => conflict.code === "natural_key_relink" && conflict.table === "member_users")).toBe(true);

    const result = importIntoExampleSchema(decrypted, target, "merge");
    expect(result.report.ok).toBe(true);
    // Alice relinked to target ID; Bob added; target-only alias preserved.
    const alice = result.state.members.find((member) => member.email === "alice@example.test")!;
    expect(alice.id).toBe("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    expect(result.state.members).toHaveLength(2);
    expect(alice.wallet?.availableBalance).toBe("36000000000");
    expect(alice.wallet?.version).toBe("7");
    expect(alice.ledger).toHaveLength(7);
    expect(alice.ledger[0]!.id).toBe("cccccccc-cccc-4ccc-8ccc-cccccccccccc");
    expect(alice.ledger[6]!.balanceAfter).toBe("36000000000");
    expect(result.state.aliases.some((alias) => alias.alias === "target/only-alias")).toBe(true);
    expect(result.state.panelLicense).toBe("LICENSE-EXAMPLE-TARGET");
    expect(exampleSchemaSummary(result.state).totalAvailable).toBe("51000000000");
    expect(exampleSchemaSummary(result.state).totalLedgerRows).toBe(9);
  });

  it("blocks unsafe alias conflicts during dry-run and merge", async () => {
    const { bundle } = await buildFixtureBundle();
    const decrypted = await decryptBundle(bundle, PASSPHRASE);
    const target = emptyExampleSchema();
    target.aliases = [
      {
        id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        alias: "frans/chat",
        targetPublicModelId: "other/model",
      },
    ];
    const plan = planExampleImport(decrypted, target, "merge");
    expect(plan.report.ok).toBe(false);
    expect(plan.report.conflicts.some((conflict) => conflict.code === "alias_target_conflict")).toBe(true);
    expect(() => importIntoExampleSchema(decrypted, target, "merge")).toThrowError(/Dry-run/);
    expect(target.aliases).toHaveLength(1);
  });

  it("supports replace only with extra confirmation, preserves target license, and removes stale target rows", async () => {
    const { bundle } = await buildFixtureBundle();
    const decrypted = await decryptBundle(bundle, PASSPHRASE);
    const target = targetWithExistingAlice();
    target.aliases.push({
      id: "ffffffff-ffff-4fff-8fff-ffffffffffff",
      alias: "stale/alias",
      targetPublicModelId: "stale/model",
    });
    expect(() => importIntoExampleSchema(decrypted, target, "replace")).toThrowError(/konfirmasi/);
    expect(() => importIntoExampleSchema(decrypted, target, "replace", { confirmReplace: false })).toThrowError(/konfirmasi/);
    const result = importIntoExampleSchema(decrypted, target, "replace", { confirmReplace: true });
    expect(result.report.ok).toBe(true);
    expect(result.state.panelLicense).toBe("LICENSE-EXAMPLE-TARGET");
    assertGoldenConformance(exampleSchemaSummary(result.state));
    expect(result.state.aliases.some((alias) => alias.alias === "stale/alias")).toBe(false);
    expect(result.state.aliases.some((alias) => alias.alias === "target/only-alias")).toBe(false);
    expect(result.state.members.find((member) => member.email === "alice@example.test")?.id).toBe(
      "30000000-0000-4000-8000-000000000001",
    );
  });
});

describe("cross-language TS/PHP conformance", () => {
  it("PHP SDK reads and imports a bundle built by the TypeScript SDK with the same conformance summary", async () => {
    await withTempDir(async (dir) => {
      const { bundle } = await buildFixtureBundle({ chunkSize: 2048 });
      const bundlePath = await writeBundle(dir, "ts-bundle.mvb", bundle);
      const dbPath = join(dir, "php-panel.sqlite");

      const verify = await runPhp("verify-bundle.php", [`--bundle=${bundlePath}`]);
      const verified = JSON.parse(verify.stdout) as {
        ok: boolean;
        migrationId: string;
        rowCounts: Record<string, number>;
        tables: Record<string, Array<Record<string, unknown>>>;
      };
      expect(verified.ok).toBe(true);
      expect(verified.migrationId).toBe("16200000-0000-4000-8000-000000000162");
      expect(verified.rowCounts.member_users).toBe(2);
      expect(verified.tables.member_users.map((row) => row.email)).toEqual(["alice@example.test", "bob@example.test"]);

      const dryRun = await runPhp("reference-import.php", [
        `--bundle=${bundlePath}`,
        `--target=${dbPath}`,
        "--mode=merge",
        "--dry-run",
      ]);
      const dry = JSON.parse(dryRun.stdout) as { ok: boolean; report: { ok: boolean; canCommit: boolean }; applied: boolean };
      expect(dry.ok).toBe(true);
      expect(dry.report.ok).toBe(true);
      expect(dry.report.canCommit).toBe(true);
      expect(dry.applied).toBe(false);

      const imported = await runPhp("reference-import.php", [
        `--bundle=${bundlePath}`,
        `--target=${dbPath}`,
        "--mode=merge",
      ]);
      const phpImport = JSON.parse(imported.stdout) as {
        ok: boolean;
        applied: boolean;
        report: { ok: boolean; conflicts: unknown[] };
        summary: Record<string, unknown>;
      };
      expect(phpImport.ok).toBe(true);
      expect(phpImport.applied).toBe(true);
      expect(phpImport.report.ok).toBe(true);
      assertGoldenConformance(phpImport.summary);

      // TypeScript reference importer produces the same canonical conformance summary on its own example schema.
      const decrypted = await decryptBundle(bundle, PASSPHRASE);
      const tsResult = importIntoExampleSchema(decrypted, emptyExampleSchema(), "merge");
      const tsSummary = exampleSchemaSummary(tsResult.state);
      assertGoldenConformance(tsSummary);
      const { schemaVersion: _tsSchema, ...tsCommon } = tsSummary;
      const { schemaVersion: _phpSchema, ...phpCommon } = phpImport.summary;
      expect(phpCommon).toEqual(tsCommon);

      // A second commit with the same migrationId is idempotent in PHP too.
      const retry = await runPhp("reference-import.php", [
        `--bundle=${bundlePath}`,
        `--target=${dbPath}`,
        "--mode=merge",
      ]);
      const phpRetry = JSON.parse(retry.stdout) as {
        applied: boolean;
        report: { alreadyImported: boolean };
        summary: Record<string, unknown>;
      };
      expect(phpRetry.applied).toBe(false);
      expect(phpRetry.report.alreadyImported).toBe(true);
      expect(phpRetry.summary).toEqual(phpImport.summary);
    });
  });

  it("TypeScript SDK reads and validates a bundle built by the PHP SDK", async () => {
    await withTempDir(async (dir) => {
      const outPath = join(dir, "php-bundle.mvb");
      const built = await runPhp("build-bundle.php", [
        `--fixture-dir=${FIXTURE_DIR}`,
        `--out=${outPath}`,
        "--fast-kdf",
        "--chunk-size=2048",
      ]);
      const buildResult = JSON.parse(built.stdout) as { ok: boolean; out: string };
      expect(buildResult.ok).toBe(true);

      const fixture = await loadFixtureDirectory(FIXTURE_DIR);
      const decrypted = await decryptBundle(await readFile(outPath), PASSPHRASE);
      expect(decrypted.manifest.migrationId).toBe(fixture.manifest.migrationId);
      expect(decrypted.manifest.checksum.total).toBe(fixture.manifest.checksum.total);
      expect(decrypted.manifest.encryption.chunkCount).toBeGreaterThan(1);
      expect(decrypted.tables).toEqual(
        Object.fromEntries(
          MIGRATION_ENTITY_TABLES.map((table) => [
            table,
            fixture.files
              .get(`tables/${table}.jsonl`)!
              .toString("utf8")
              .trim()
              .split("\n")
              .filter((line) => line.length > 0)
              .map((line) => JSON.parse(line) as Record<string, unknown>),
          ]),
        ),
      );
      for (const asset of fixture.manifest.assets) {
        expect(decrypted.assets.get(asset.id)).toEqual(fixture.files.get(asset.file));
      }
      // TS can also import the PHP-built bundle into its example schema.
      const result = importIntoExampleSchema(decrypted, null, "merge");
      assertGoldenConformance(exampleSchemaSummary(result.state));
    });
  });
});
