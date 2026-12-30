import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { Algorithm, hashRaw } from "@node-rs/argon2";
import { MigrationBundleError } from "./errors.js";
import {
  BUNDLE_FORMAT_VERSION,
  DEFAULT_CHUNK_SIZE,
  IV_BYTES,
  SALT_BYTES,
  TAG_BYTES,
  assertValidManifest,
  buildEncryptionMetadata,
  buildManifest,
  canonicalJson,
  normalizeFiles,
  validateManifest,
  type BundleAssetDescriptor,
  type BundleEncryption,
  type BundleKdfParams,
  type BundleMetadata,
  type BundleSource,
  type MigrationManifest,
} from "./manifest.js";
import {
  assertValidBundle,
  packManifestParts,
  unpackPayload,
  validateBundle,
  type BundleValidationResult,
} from "./payload.js";
import type { MigrationEntityTable } from "./entities.js";

export const BUNDLE_MAGIC = Buffer.from("MVBUNDL1", "ascii");
export const BUNDLE_MAGIC_LENGTH = BUNDLE_MAGIC.length;
const HEADER_LENGTH_BYTES = 4;
const FRAME_LENGTH_BYTES = 4;

export type CreateBundleInput = {
  migrationId: string;
  createdAt: string;
  source: BundleSource;
  metadata: BundleMetadata;
  files: ReadonlyMap<string, Uint8Array | string> | Record<string, Uint8Array | string>;
  assets: readonly BundleAssetDescriptor[];
  passphrase: string;
  chunkSize?: number;
  kdf?: Partial<Pick<BundleKdfParams, "memoryKiB" | "timeCost" | "parallelism">>;
  /** Test/conformance seam; production callers should omit and use a random 16-byte salt. */
  salt?: Uint8Array;
  /** Test/conformance seam; production callers should omit and use random 12-byte IVs. */
  ivGenerator?: (chunkIndex: number) => Uint8Array;
};

export type DecryptedBundle = Extract<BundleValidationResult, { ok: true }>;

function requirePassphrase(passphrase: unknown): string {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new MigrationBundleError("invalid_argument", "Owner passphrase is required");
  }
  return passphrase;
}

/**
 * AAD binds the raw canonical manifest header bytes (including per-part SHA-256, total
 * checksum, KDF metadata, and chunk count) to every chunk index.
 */
export function buildChunkAad(headerBytes: Uint8Array, chunkIndex: number): Buffer {
  const manifestDigest = createHash("sha256").update(headerBytes).digest();
  const index = Buffer.alloc(4);
  index.writeUInt32BE(chunkIndex >>> 0, 0);
  return Buffer.concat([Buffer.from(`${BUNDLE_FORMAT_VERSION}\0`, "utf8"), manifestDigest, index]);
}

/** Derives the 32-byte bundle key with Argon2id using the manifest KDF parameters. */
export async function deriveBundleKey(passphrase: string, kdf: BundleKdfParams): Promise<Buffer> {
  const secret = requirePassphrase(passphrase);
  const salt = Buffer.from(kdf.salt, "base64url");
  if (salt.length !== SALT_BYTES) {
    throw new MigrationBundleError("schema_invalid", "Invalid KDF salt length");
  }
  let raw: Buffer;
  try {
    raw = await hashRaw(secret, {
      algorithm: Algorithm.Argon2id,
      salt,
      memoryCost: kdf.memoryKiB,
      timeCost: kdf.timeCost,
      parallelism: kdf.parallelism,
      outputLen: kdf.keyLength,
    });
  } catch {
    throw new MigrationBundleError("invalid_argument", "Bundle key derivation failed");
  }
  return Buffer.from(raw);
}

function validateChunkOptions(encryption: BundleEncryption, payloadLength: number): void {
  const expectedChunks = payloadLength === 0 ? 0 : Math.ceil(payloadLength / encryption.chunkSize);
  if (encryption.plaintextBytes !== payloadLength || encryption.chunkCount !== expectedChunks) {
    throw new MigrationBundleError("invalid_argument", "Encryption metadata does not match payload size");
  }
}

/**
 * Low-level seal seam used by encryptBundle and conformance tests. Callers should normally
 * use encryptBundle(), which also validates the bundle contents before sealing.
 */
export async function sealBundlePayload(
  rawManifest: unknown,
  payload: Uint8Array,
  passphrase: string,
  options: { ivGenerator?: (chunkIndex: number) => Uint8Array } = {},
): Promise<Buffer> {
  const manifest = assertValidManifest(rawManifest);
  const secret = requirePassphrase(passphrase);
  const payloadBuffer = Buffer.from(payload);
  validateChunkOptions(manifest.encryption, payloadBuffer.length);

  const headerBytes = Buffer.from(canonicalJson(manifest), "utf8");
  if (headerBytes.length > 0xffffffff) {
    throw new MigrationBundleError("invalid_argument", "Manifest header is too large");
  }

  const key = await deriveBundleKey(secret, manifest.encryption.kdf);
  try {
    const frames: Buffer[] = [];
    const chunkSize = manifest.encryption.chunkSize;
    for (let index = 0; index < manifest.encryption.chunkCount; index += 1) {
      const start = index * chunkSize;
      const end = Math.min(start + chunkSize, payloadBuffer.length);
      const plaintextChunk = payloadBuffer.subarray(start, end);
      const ivRaw = options.ivGenerator ? options.ivGenerator(index) : randomBytes(IV_BYTES);
      const iv = Buffer.from(ivRaw);
      if (iv.length !== IV_BYTES) {
        throw new MigrationBundleError("invalid_argument", "Chunk IV must be 12 bytes");
      }
      const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
      cipher.setAAD(buildChunkAad(headerBytes, index));
      const ciphertext = Buffer.concat([cipher.update(plaintextChunk), cipher.final()]);
      const tag = cipher.getAuthTag();
      const frameHeader = Buffer.alloc(FRAME_LENGTH_BYTES);
      frameHeader.writeUInt32BE(ciphertext.length, 0);
      frames.push(frameHeader, iv, tag, ciphertext);
    }

    const headerLength = Buffer.alloc(HEADER_LENGTH_BYTES);
    headerLength.writeUInt32BE(headerBytes.length, 0);
    return Buffer.concat([BUNDLE_MAGIC, headerLength, headerBytes, ...frames]);
  } finally {
    key.fill(0);
  }
}

/** Builds a complete v1 manifest, validates contents, and returns an encrypted `.mvb` bundle. */
export async function encryptBundle(
  input: CreateBundleInput,
): Promise<{ bundle: Buffer; manifest: MigrationManifest }> {
  const secret = requirePassphrase(input.passphrase);
  const files = normalizeFiles(input.files);
  const salt = input.salt ? Buffer.from(input.salt) : randomBytes(SALT_BYTES);
  if (salt.length !== SALT_BYTES) {
    throw new MigrationBundleError("invalid_argument", "KDF salt must be 16 bytes");
  }
  const chunkSize = input.chunkSize ?? DEFAULT_CHUNK_SIZE;

  const provisionalEncryption = buildEncryptionMetadata({
    plaintextBytes: 0,
    chunkSize,
    salt,
    ...(input.kdf ? { kdf: input.kdf } : {}),
  });
  const provisionalManifest = buildManifest({
    migrationId: input.migrationId,
    createdAt: input.createdAt,
    source: input.source,
    metadata: input.metadata,
    files,
    assets: input.assets,
    encryption: provisionalEncryption,
  });
  const payload = packManifestParts(provisionalManifest, files);
  const encryption = buildEncryptionMetadata({
    plaintextBytes: payload.length,
    chunkSize,
    salt,
    ...(input.kdf ? { kdf: input.kdf } : {}),
  });
  const manifest = buildManifest({
    migrationId: input.migrationId,
    createdAt: input.createdAt,
    source: input.source,
    metadata: input.metadata,
    files,
    assets: input.assets,
    encryption,
  });
  assertValidBundle(manifest, files);

  const bundle = await sealBundlePayload(
    manifest,
    payload,
    secret,
    input.ivGenerator ? { ivGenerator: input.ivGenerator } : {},
  );
  return { bundle, manifest };
}

/**
 * Authenticates and decrypts the entire bundle, verifies schema/checksums/ledger invariants,
 * and only then returns data. Any failure throws without returning partial output.
 */
export async function decryptBundle(bundle: Uint8Array, passphrase: string): Promise<DecryptedBundle> {
  const secret = requirePassphrase(passphrase);
  const buffer = Buffer.from(bundle);
  if (
    buffer.length < BUNDLE_MAGIC_LENGTH + HEADER_LENGTH_BYTES ||
    !buffer.subarray(0, BUNDLE_MAGIC_LENGTH).equals(BUNDLE_MAGIC)
  ) {
    throw new MigrationBundleError("invalid_bundle", "Invalid migration bundle container");
  }
  let offset = BUNDLE_MAGIC_LENGTH;
  const headerLength = buffer.readUInt32BE(offset);
  offset += HEADER_LENGTH_BYTES;
  if (headerLength === 0 || offset + headerLength > buffer.length) {
    throw new MigrationBundleError("invalid_bundle", "Invalid migration bundle manifest header");
  }
  const headerBytes = Buffer.from(buffer.subarray(offset, offset + headerLength));
  offset += headerLength;

  let parsedHeader: unknown;
  try {
    parsedHeader = JSON.parse(headerBytes.toString("utf8"));
  } catch {
    throw new MigrationBundleError("invalid_bundle", "Invalid migration bundle manifest header");
  }
  const manifestResult = validateManifest(parsedHeader);
  if (!manifestResult.ok) {
    throw new MigrationBundleError(
      manifestResult.code,
      manifestResult.code === "unsupported_format_version"
        ? "Unsupported migration bundle format version"
        : `Invalid migration bundle manifest: ${manifestResult.errors.slice(0, 3).join("; ")}`,
    );
  }
  const manifest = manifestResult.manifest;

  const key = await deriveBundleKey(secret, manifest.encryption.kdf);
  try {
    const plaintextChunks: Buffer[] = [];
    const chunkSize = manifest.encryption.chunkSize;
    let remaining = manifest.encryption.plaintextBytes;
    for (let index = 0; index < manifest.encryption.chunkCount; index += 1) {
      const expectedLength = Math.min(chunkSize, remaining);
      if (expectedLength <= 0) {
        throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
      }
      if (offset + FRAME_LENGTH_BYTES + IV_BYTES + TAG_BYTES > buffer.length) {
        throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
      }
      const ciphertextLength = buffer.readUInt32BE(offset);
      offset += FRAME_LENGTH_BYTES;
      if (ciphertextLength !== expectedLength) {
        throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
      }
      if (offset + IV_BYTES + TAG_BYTES + ciphertextLength > buffer.length) {
        throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
      }
      const iv = Buffer.from(buffer.subarray(offset, offset + IV_BYTES));
      offset += IV_BYTES;
      const tag = Buffer.from(buffer.subarray(offset, offset + TAG_BYTES));
      offset += TAG_BYTES;
      const ciphertext = Buffer.from(buffer.subarray(offset, offset + ciphertextLength));
      offset += ciphertextLength;

      try {
        const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
        decipher.setAAD(buildChunkAad(headerBytes, index));
        decipher.setAuthTag(tag);
        const chunk = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        if (chunk.length !== expectedLength) {
          throw new Error("chunk length mismatch");
        }
        plaintextChunks.push(chunk);
      } catch {
        throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
      }
      remaining -= expectedLength;
    }
    if (offset !== buffer.length || remaining !== 0) {
      throw new MigrationBundleError("decryption_failed", "Bundle authentication failed");
    }

    let files: Map<string, Buffer>;
    try {
      files = unpackPayload(Buffer.concat(plaintextChunks));
    } catch (error) {
      if (error instanceof MigrationBundleError) throw error;
      throw new MigrationBundleError("invalid_payload", "Invalid migration bundle payload");
    }
    const validated = validateBundle(manifest, files);
    if (!validated.ok) {
      throw new MigrationBundleError(
        validated.code,
        `Invalid migration bundle: ${validated.errors.slice(0, 3).join("; ")}`,
      );
    }
    return validated;
  } finally {
    key.fill(0);
  }
}

/** Convenience accessor for one table's rows from a decrypted bundle. */
export function bundleTableRows(
  bundle: DecryptedBundle,
  table: MigrationEntityTable,
): Record<string, unknown>[] {
  return bundle.tables[table];
}
