#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import {
  decryptBundle,
  dryRunExampleImport,
  encryptBundle,
  exampleSchemaSummary,
  importIntoExampleSchema,
  loadFixtureDirectory,
  validateBundle,
  validateManifest,
} from "./index.js";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function hasFlag(name: string): boolean {
  return process.argv.includes(`--${name}`);
}

function passphraseFromEnv(): string {
  const envName = arg("passphrase-env") ?? "MENVORA_BUNDLE_PASSPHRASE";
  const value = process.env[envName];
  if (!value) throw new Error(`Passphrase environment variable ${envName} is not set`);
  return value;
}

async function commandBuild(): Promise<void> {
  const dir = arg("fixture-dir");
  const out = arg("out");
  if (!dir || !out) throw new Error("Usage: build --fixture-dir <dir> --out <bundle.mvb>");
  const fixture = await loadFixtureDirectory(dir);
  const fast = hasFlag("fast-kdf");
  const { bundle } = await encryptBundle({
    migrationId: fixture.manifest.migrationId,
    createdAt: fixture.manifest.createdAt,
    source: fixture.manifest.source,
    metadata: fixture.manifest.metadata,
    files: fixture.files,
    assets: fixture.assets,
    passphrase: passphraseFromEnv(),
    ...(arg("chunk-size") ? { chunkSize: Number(arg("chunk-size")) } : {}),
    ...(fast ? { kdf: { memoryKiB: 8192, timeCost: 1, parallelism: 1 } } : {}),
  });
  await writeFile(out, bundle);
  console.log(JSON.stringify({ ok: true, out, bytes: bundle.length }));
}

async function commandValidate(): Promise<void> {
  const fixtureDir = arg("fixture-dir");
  if (!fixtureDir) throw new Error("Usage: validate --fixture-dir <dir>");
  const fixture = await loadFixtureDirectory(fixtureDir);
  const manifest = validateManifest(fixture.manifest);
  if (!manifest.ok) throw new Error(JSON.stringify(manifest.errors));
  const result = validateBundle(fixture.manifest, fixture.files);
  if (!result.ok) throw new Error(JSON.stringify(result.errors));
  console.log(
    JSON.stringify({
      ok: true,
      formatVersion: result.manifest.formatVersion,
      migrationId: result.manifest.migrationId,
      rowCounts: result.manifest.rowCounts,
      assets: result.manifest.assets.length,
    }),
  );
}

async function commandInspect(): Promise<void> {
  const bundlePath = arg("bundle");
  if (!bundlePath) throw new Error("Usage: inspect --bundle <bundle.mvb>");
  const decrypted = await decryptBundle(await readFile(bundlePath), passphraseFromEnv());
  console.log(
    JSON.stringify({
      ok: true,
      formatVersion: decrypted.manifest.formatVersion,
      migrationId: decrypted.manifest.migrationId,
      rowCounts: decrypted.manifest.rowCounts,
      assets: [...decrypted.assets.keys()],
    }),
  );
}

async function commandImport(): Promise<void> {
  const bundlePath = arg("bundle");
  if (!bundlePath) throw new Error("Usage: import --bundle <bundle.mvb> [--target <schema.json>] [--mode merge|replace]");
  const mode = arg("mode") === "replace" ? "replace" : "merge";
  const targetPath = arg("target");
  let target = null;
  if (targetPath) {
    try {
      target = JSON.parse(await readFile(targetPath, "utf8"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      target = null;
    }
  }
  const bundle = await decryptBundle(await readFile(bundlePath), passphraseFromEnv());
  const options = {
    confirmReplace: hasFlag("confirm-replace"),
    ...(arg("confirmation") !== undefined ? { confirmation: arg("confirmation")! } : {}),
  };
  if (hasFlag("dry-run")) {
    const report = dryRunExampleImport(bundle, target, mode, options);
    console.log(JSON.stringify({ report, summary: target ? exampleSchemaSummary(target) : null }, null, 2));
    return;
  }
  const result = importIntoExampleSchema(bundle, target, mode, options);
  if (targetPath && result.applied) {
    await writeFile(targetPath, JSON.stringify(result.state, null, 2));
  }
  const report = result.report;
  console.log(
    JSON.stringify(
      {
        report,
        summary: exampleSchemaSummary(result.state),
        applied: result.applied,
        target: targetPath ?? null,
      },
      null,
      2,
    ),
  );
}

async function main(): Promise<void> {
  const command = process.argv[2];
  if (command === "build") await commandBuild();
  else if (command === "validate") await commandValidate();
  else if (command === "inspect") await commandInspect();
  else if (command === "import") await commandImport();
  else throw new Error("Usage: menvora-migration <build|validate|inspect|import> [options]");
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "Migration command failed";
  console.error(JSON.stringify({ ok: false, error: message }));
  process.exitCode = 1;
});
