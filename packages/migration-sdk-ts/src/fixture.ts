import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { encryptBundle } from "./crypto.js";
import type { BundleAssetDescriptor, MigrationManifest } from "./manifest.js";

export type LoadedFixture = {
  manifest: MigrationManifest;
  files: Map<string, Buffer>;
  assets: BundleAssetDescriptor[];
};

/** Loads a plaintext golden fixture directory (manifest.json + tables/ + assets/). */
export async function loadFixtureDirectory(dir: string): Promise<LoadedFixture> {
  const manifest = JSON.parse(await readFile(join(dir, "manifest.json"), "utf8")) as MigrationManifest;
  const files = new Map<string, Buffer>();
  for (const part of [...manifest.entities, ...manifest.assets]) {
    files.set(part.file, await readFile(join(dir, part.file)));
  }
  return {
    manifest,
    files,
    assets: manifest.assets.map((asset) => ({
      id: asset.id,
      kind: asset.kind,
      file: asset.file,
      mime: asset.mime,
    })),
  };
}

/** Builds an encrypted `.mvb` bundle from a plaintext fixture directory. */
export async function buildBundleFromFixtureDirectory(
  dir: string,
  passphrase: string,
  options: {
    chunkSize?: number;
    kdf?: { memoryKiB?: number; timeCost?: number; parallelism?: number };
    salt?: Uint8Array;
    ivGenerator?: (chunkIndex: number) => Uint8Array;
  } = {},
): Promise<{ bundle: Buffer; manifest: MigrationManifest }> {
  const fixture = await loadFixtureDirectory(dir);
  return encryptBundle({
    migrationId: fixture.manifest.migrationId,
    createdAt: fixture.manifest.createdAt,
    source: fixture.manifest.source,
    metadata: fixture.manifest.metadata,
    files: fixture.files,
    assets: fixture.assets,
    passphrase,
    ...(options.chunkSize !== undefined ? { chunkSize: options.chunkSize } : {}),
    ...(options.kdf ? { kdf: options.kdf } : {}),
    ...(options.salt ? { salt: options.salt } : {}),
    ...(options.ivGenerator ? { ivGenerator: options.ivGenerator } : {}),
  });
}
