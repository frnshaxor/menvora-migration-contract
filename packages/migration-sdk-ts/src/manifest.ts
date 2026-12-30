import { createHash } from "node:crypto";
import {
  ASSET_KINDS,
  ASSET_MIMES,
  ASSET_PART_PATH_RE,
  MIGRATION_ENTITY_SET,
  MIGRATION_ENTITY_TABLES,
  tablePartPath,
  type MigrationAssetKind,
  type MigrationAssetMime,
  type MigrationEntityTable,
} from "./entities.js";
import { MigrationBundleError } from "./errors.js";
import { validateManifestJsonSchema } from "./schema-validator.js";

export const BUNDLE_FORMAT_VERSION = "menvora-migration-bundle/1";
export const BUNDLE_KDF_ALGORITHM = "argon2id";
export const BUNDLE_CIPHER_ALGORITHM = "aes-256-gcm";
export const BUNDLE_ENCRYPTION_MODE = "chunked-secretstream";
export const BUNDLE_EXPORTED_BY_DEFAULT = "menvora-reseller";

export const SOURCE_PANELS = ["hosted", "custom_vps", "custom_laravel", "custom_mandiri"] as const;
export type BundleSourcePanel = (typeof SOURCE_PANELS)[number];

export const DEFAULT_CHUNK_SIZE = 1024 * 1024;
export const MIN_CHUNK_SIZE = 1024;
export const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const TAG_BYTES = 16;

export const DEFAULT_KDF_PARAMS = {
  memoryKiB: 65_536,
  timeCost: 3,
  parallelism: 1,
  keyLength: 32,
} as const;
export const MIN_KDF_MEMORY_KIB = 8 * 1024;
export const MAX_KDF_MEMORY_KIB = 1024 * 1024;
export const MAX_KDF_TIME_COST = 10;
export const MAX_KDF_PARALLELISM = 4;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{2,29}$/;

export type BundleSource = {
  app: string;
  appVersion: string;
  schemaVersion: string;
  tenantId: string;
  tenantSlug: string;
};

export type BundleMetadata = {
  sourcePanel: BundleSourcePanel;
  sourceBaseUrl?: string;
  primaryDomain: string;
  customDomains: string[];
  exportedBy: string;
  exportedAt: string;
  notes?: string;
};

export type BundleEntityPart = {
  name: MigrationEntityTable;
  file: string;
  rowCount: number;
  byteSize: number;
  sha256: string;
};

export type BundleAssetPart = {
  id: string;
  kind: MigrationAssetKind;
  file: string;
  mime: MigrationAssetMime;
  byteSize: number;
  sha256: string;
};

export type BundleKdfParams = {
  algorithm: typeof BUNDLE_KDF_ALGORITHM;
  salt: string;
  memoryKiB: number;
  timeCost: number;
  parallelism: number;
  keyLength: 32;
};

export type BundleEncryption = {
  algorithm: typeof BUNDLE_CIPHER_ALGORITHM;
  mode: typeof BUNDLE_ENCRYPTION_MODE;
  chunkSize: number;
  chunkCount: number;
  plaintextBytes: number;
  kdf: BundleKdfParams;
};

export type BundleChecksum = {
  algorithm: "sha256";
  total: string;
};

export type MigrationManifest = {
  formatVersion: typeof BUNDLE_FORMAT_VERSION;
  migrationId: string;
  createdAt: string;
  source: BundleSource;
  metadata: BundleMetadata;
  entities: BundleEntityPart[];
  assets: BundleAssetPart[];
  rowCounts: Record<MigrationEntityTable, number>;
  checksum: BundleChecksum;
  encryption: BundleEncryption;
};

export type ManifestValidationResult =
  | { ok: true; manifest: MigrationManifest }
  | {
      ok: false;
      code: "schema_invalid" | "unsupported_format_version";
      errors: string[];
    };

export type BundleAssetDescriptor = {
  id: string;
  kind: MigrationAssetKind;
  file: string;
  mime: MigrationAssetMime;
};

export type BuildManifestInput = {
  migrationId: string;
  createdAt: string;
  source: BundleSource;
  metadata: BundleMetadata;
  files: ReadonlyMap<string, Uint8Array> | Record<string, Uint8Array | string>;
  assets: readonly BundleAssetDescriptor[];
  encryption: BundleEncryption;
};

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deterministic JSON with recursively sorted object keys; no whitespace. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new MigrationBundleError("invalid_argument", "Invalid number in manifest");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new MigrationBundleError("invalid_argument", "Unsupported value in manifest");
}

export function normalizeFiles(
  files: ReadonlyMap<string, Uint8Array | string> | Record<string, Uint8Array | string>,
): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const entries = files instanceof Map ? [...files.entries()] : Object.entries(files);
  for (const [path, raw] of entries) {
    if (typeof path !== "string" || !path || path.includes("..") || path.startsWith("/") || path.includes("\\")) {
      throw new MigrationBundleError("invalid_argument", "Invalid bundle part path");
    }
    if (out.has(path)) {
      throw new MigrationBundleError("invalid_argument", "Duplicate bundle part path");
    }
    if (typeof raw === "string") out.set(path, Buffer.from(raw, "utf8"));
    else if (raw instanceof Uint8Array) out.set(path, Buffer.from(raw));
    else throw new MigrationBundleError("invalid_argument", "Bundle part must be bytes or text");
  }
  return out;
}

/** Parses strict JSONL (one JSON object per line, optional single trailing newline). */
export function parseJsonlRows(raw: Uint8Array | string, label = "table"): Record<string, unknown>[] {
  const text = typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8");
  if (text === "") return [];
  const lines = text.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const rows: Record<string, unknown>[] = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]!;
    if (line === "") {
      throw new MigrationBundleError("invalid_payload", `${label}: blank line at line ${index + 1}`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      throw new MigrationBundleError("invalid_payload", `${label}: invalid JSON at line ${index + 1}`);
    }
    if (!isPlainObject(parsed)) {
      throw new MigrationBundleError("invalid_payload", `${label}: line ${index + 1} must be a JSON object`);
    }
    rows.push(parsed);
  }
  return rows;
}

export function serializeJsonl(rows: readonly Record<string, unknown>[]): string {
  if (rows.length === 0) return "";
  return `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`;
}

export function computeTotalChecksum(parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

export function buildEncryptionMetadata(input: {
  plaintextBytes: number;
  chunkSize?: number;
  salt: Uint8Array;
  kdf?: Partial<Pick<BundleKdfParams, "memoryKiB" | "timeCost" | "parallelism">>;
}): BundleEncryption {
  const chunkSize = input.chunkSize ?? DEFAULT_CHUNK_SIZE;
  if (input.salt.length !== SALT_BYTES) {
    throw new MigrationBundleError("invalid_argument", "KDF salt must be 16 bytes");
  }
  return {
    algorithm: BUNDLE_CIPHER_ALGORITHM,
    mode: BUNDLE_ENCRYPTION_MODE,
    chunkSize,
    chunkCount: input.plaintextBytes === 0 ? 0 : Math.ceil(input.plaintextBytes / chunkSize),
    plaintextBytes: input.plaintextBytes,
    kdf: {
      algorithm: BUNDLE_KDF_ALGORITHM,
      salt: Buffer.from(input.salt).toString("base64url"),
      memoryKiB: input.kdf?.memoryKiB ?? DEFAULT_KDF_PARAMS.memoryKiB,
      timeCost: input.kdf?.timeCost ?? DEFAULT_KDF_PARAMS.timeCost,
      parallelism: input.kdf?.parallelism ?? DEFAULT_KDF_PARAMS.parallelism,
      keyLength: 32,
    },
  };
}

function getPart(files: ReadonlyMap<string, Uint8Array>, path: string): Uint8Array {
  const bytes = files.get(path);
  if (!bytes) throw new MigrationBundleError("invalid_argument", `Missing bundle part: ${path}`);
  return bytes;
}

/**
 * Builds a canonical manifest from actual part bytes. Entities always appear in canonical
 * order; assets are sorted by file path. Row counts are derived from the JSONL parts.
 */
export function buildManifest(input: BuildManifestInput): MigrationManifest {
  const files = normalizeFiles(input.files);
  const expectedEntityPaths = new Set(MIGRATION_ENTITY_TABLES.map((table) => tablePartPath(table)));
  const assetDescriptors = [...input.assets].sort((a, b) => a.file.localeCompare(b.file));
  const expectedAssetPaths = new Set(assetDescriptors.map((asset) => asset.file));
  for (const path of files.keys()) {
    if (!expectedEntityPaths.has(path) && !expectedAssetPaths.has(path)) {
      throw new MigrationBundleError("invalid_argument", `Unexpected bundle part: ${path}`);
    }
  }

  const entities: BundleEntityPart[] = MIGRATION_ENTITY_TABLES.map((table) => {
    const file = tablePartPath(table);
    const bytes = getPart(files, file);
    const rows = parseJsonlRows(bytes, file);
    return {
      name: table,
      file,
      rowCount: rows.length,
      byteSize: bytes.byteLength,
      sha256: sha256Hex(bytes),
    };
  });

  const assets: BundleAssetPart[] = assetDescriptors.map((asset) => {
    if (!ASSET_PART_PATH_RE.test(asset.file) || asset.file.includes("..")) {
      throw new MigrationBundleError("invalid_argument", "Invalid asset part path");
    }
    const bytes = getPart(files, asset.file);
    return {
      id: asset.id,
      kind: asset.kind,
      file: asset.file,
      mime: asset.mime,
      byteSize: bytes.byteLength,
      sha256: sha256Hex(bytes),
    };
  });

  const rowCounts = Object.fromEntries(entities.map((part) => [part.name, part.rowCount])) as Record<
    MigrationEntityTable,
    number
  >;

  const checksumParts = [
    ...entities.map((part) => getPart(files, part.file)),
    ...assets.map((part) => getPart(files, part.file)),
  ];

  return {
    formatVersion: BUNDLE_FORMAT_VERSION,
    migrationId: input.migrationId,
    createdAt: input.createdAt,
    source: input.source,
    metadata: input.metadata,
    entities,
    assets,
    rowCounts,
    checksum: { algorithm: "sha256", total: computeTotalChecksum(checksumParts) },
    encryption: input.encryption,
  };
}

function isIsoDateTime(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value)) return false;
  return !Number.isNaN(Date.parse(value));
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

function isSha256(value: unknown): value is string {
  return typeof value === "string" && SHA256_RE.test(value);
}

function hasExactKeys(record: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!Object.hasOwn(record, key)) return false;
  }
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function validateSource(raw: unknown, errors: string[]): void {
  if (!isPlainObject(raw)) {
    errors.push("source: must be an object");
    return;
  }
  if (!hasExactKeys(raw, ["app", "appVersion", "schemaVersion", "tenantId", "tenantSlug"])) {
    errors.push("source: invalid fields");
    return;
  }
  if (!isNonEmptyString(raw.app)) errors.push("source.app: must be a non-empty string");
  if (!isNonEmptyString(raw.appVersion)) errors.push("source.appVersion: must be a non-empty string");
  if (!isNonEmptyString(raw.schemaVersion)) errors.push("source.schemaVersion: must be a non-empty string");
  if (!isUuid(raw.tenantId)) errors.push("source.tenantId: must be a UUID");
  if (typeof raw.tenantSlug !== "string" || !SLUG_RE.test(raw.tenantSlug)) {
    errors.push("source.tenantSlug: must be a valid slug");
  }
}

function validateMetadata(raw: unknown, errors: string[]): void {
  if (!isPlainObject(raw)) {
    errors.push("metadata: must be an object");
    return;
  }
  if (
    !hasExactKeys(
      raw,
      ["sourcePanel", "primaryDomain", "customDomains", "exportedBy", "exportedAt"],
      ["sourceBaseUrl", "notes"],
    )
  ) {
    errors.push("metadata: invalid fields");
    return;
  }
  if (typeof raw.sourcePanel !== "string" || !(SOURCE_PANELS as readonly string[]).includes(raw.sourcePanel)) {
    errors.push("metadata.sourcePanel: invalid value");
  }
  if (raw.sourceBaseUrl !== undefined && !isNonEmptyString(raw.sourceBaseUrl)) {
    errors.push("metadata.sourceBaseUrl: must be a non-empty string when present");
  }
  if (!isNonEmptyString(raw.primaryDomain)) errors.push("metadata.primaryDomain: must be a non-empty string");
  if (!Array.isArray(raw.customDomains)) {
    errors.push("metadata.customDomains: must be an array");
  } else {
    const seen = new Set<string>();
    for (let i = 0; i < raw.customDomains.length; i += 1) {
      const domain = raw.customDomains[i];
      if (!isNonEmptyString(domain) || domain.includes("/") || domain.includes("\\") || seen.has(domain)) {
        errors.push(`metadata.customDomains[${i}]: must be a unique hostname`);
      } else {
        seen.add(domain);
      }
    }
  }
  if (!isNonEmptyString(raw.exportedBy)) errors.push("metadata.exportedBy: must be a non-empty string");
  if (!isIsoDateTime(raw.exportedAt)) errors.push("metadata.exportedAt: must be an ISO timestamp");
  if (raw.notes !== undefined && typeof raw.notes !== "string") {
    errors.push("metadata.notes: must be a string");
  }
}

function validateEncryption(raw: unknown, errors: string[]): void {
  if (!isPlainObject(raw)) {
    errors.push("encryption: must be an object");
    return;
  }
  if (
    !hasExactKeys(raw, ["algorithm", "mode", "chunkSize", "chunkCount", "plaintextBytes", "kdf"])
  ) {
    errors.push("encryption: invalid fields");
    return;
  }
  if (raw.algorithm !== BUNDLE_CIPHER_ALGORITHM) errors.push("encryption.algorithm: unsupported value");
  if (raw.mode !== BUNDLE_ENCRYPTION_MODE) errors.push("encryption.mode: unsupported value");
  if (
    typeof raw.chunkSize !== "number" ||
    !Number.isInteger(raw.chunkSize) ||
    raw.chunkSize < MIN_CHUNK_SIZE ||
    raw.chunkSize > MAX_CHUNK_SIZE
  ) {
    errors.push("encryption.chunkSize: out of range");
  }
  if (!isNonNegativeInt(raw.plaintextBytes)) {
    errors.push("encryption.plaintextBytes: must be a non-negative integer");
  }
  if (!isNonNegativeInt(raw.chunkCount)) {
    errors.push("encryption.chunkCount: must be a non-negative integer");
  }
  if (
    typeof raw.chunkSize === "number" &&
    Number.isInteger(raw.chunkSize) &&
    raw.chunkSize >= MIN_CHUNK_SIZE &&
    raw.chunkSize <= MAX_CHUNK_SIZE &&
    isNonNegativeInt(raw.plaintextBytes) &&
    isNonNegativeInt(raw.chunkCount)
  ) {
    const expected = raw.plaintextBytes === 0 ? 0 : Math.ceil(raw.plaintextBytes / raw.chunkSize);
    if (raw.chunkCount !== expected) errors.push("encryption.chunkCount: inconsistent with plaintextBytes/chunkSize");
  }

  const kdf = raw.kdf;
  if (!isPlainObject(kdf)) {
    errors.push("encryption.kdf: must be an object");
    return;
  }
  if (
    !hasExactKeys(kdf, ["algorithm", "salt", "memoryKiB", "timeCost", "parallelism", "keyLength"])
  ) {
    errors.push("encryption.kdf: invalid fields");
    return;
  }
  if (kdf.algorithm !== BUNDLE_KDF_ALGORITHM) errors.push("encryption.kdf.algorithm: unsupported value");
  if (typeof kdf.salt !== "string" || !BASE64URL_RE.test(kdf.salt)) {
    errors.push("encryption.kdf.salt: must be base64url text");
  } else {
    const decoded = Buffer.from(kdf.salt, "base64url");
    if (decoded.length !== SALT_BYTES || decoded.toString("base64url") !== kdf.salt) {
      errors.push("encryption.kdf.salt: must encode exactly 16 bytes as unpadded base64url");
    }
  }
  if (
    typeof kdf.memoryKiB !== "number" ||
    !Number.isInteger(kdf.memoryKiB) ||
    kdf.memoryKiB < MIN_KDF_MEMORY_KIB ||
    kdf.memoryKiB > MAX_KDF_MEMORY_KIB
  ) {
    errors.push("encryption.kdf.memoryKiB: out of range");
  }
  if (
    typeof kdf.timeCost !== "number" ||
    !Number.isInteger(kdf.timeCost) ||
    kdf.timeCost < 1 ||
    kdf.timeCost > MAX_KDF_TIME_COST
  ) {
    errors.push("encryption.kdf.timeCost: out of range");
  }
  if (
    typeof kdf.parallelism !== "number" ||
    !Number.isInteger(kdf.parallelism) ||
    kdf.parallelism < 1 ||
    kdf.parallelism > MAX_KDF_PARALLELISM
  ) {
    errors.push("encryption.kdf.parallelism: out of range");
  }
  if (kdf.keyLength !== 32) errors.push("encryption.kdf.keyLength: must be 32");
}

/** Pure, I/O-free structural validation of a bundle manifest. Never echoes input values. */
export function validateManifest(raw: unknown): ManifestValidationResult {
  if (!isPlainObject(raw)) {
    return { ok: false, code: "schema_invalid", errors: ["manifest: must be an object"] };
  }
  if (raw.formatVersion !== BUNDLE_FORMAT_VERSION) {
    if (typeof raw.formatVersion === "string") {
      return {
        ok: false,
        code: "unsupported_format_version",
        errors: ["formatVersion: unsupported version"],
      };
    }
    return { ok: false, code: "schema_invalid", errors: ["formatVersion: missing or invalid"] };
  }
  const schemaResult = validateManifestJsonSchema(raw);
  if (!schemaResult.ok) {
    return { ok: false, code: "schema_invalid", errors: schemaResult.errors };
  }

  const errors: string[] = [];
  if (!hasExactKeys(raw, [
    "formatVersion",
    "migrationId",
    "createdAt",
    "source",
    "metadata",
    "entities",
    "assets",
    "rowCounts",
    "checksum",
    "encryption",
  ])) {
    errors.push("manifest: invalid fields");
  }
  if (!isUuid(raw.migrationId)) errors.push("migrationId: must be a UUID");
  if (!isIsoDateTime(raw.createdAt)) errors.push("createdAt: must be an ISO timestamp");
  validateSource(raw.source, errors);
  validateMetadata(raw.metadata, errors);
  validateEncryption(raw.encryption, errors);

  const entityRowCounts = new Map<string, number>();
  if (!Array.isArray(raw.entities)) {
    errors.push("entities: must be an array");
  } else {
    if (raw.entities.length !== MIGRATION_ENTITY_TABLES.length) {
      errors.push("entities: must contain every v1 entity exactly once");
    }
    const seen = new Set<string>();
    for (let i = 0; i < raw.entities.length; i += 1) {
      const entry = raw.entities[i];
      const label = `entities[${i}]`;
      if (!isPlainObject(entry)) {
        errors.push(`${label}: must be an object`);
        continue;
      }
      if (!hasExactKeys(entry, ["name", "file", "rowCount", "byteSize", "sha256"])) {
        errors.push(`${label}: invalid fields`);
        continue;
      }
      if (typeof entry.name !== "string" || !MIGRATION_ENTITY_SET.has(entry.name)) {
        errors.push(`${label}.name: unknown entity`);
        continue;
      }
      if (seen.has(entry.name)) errors.push(`${label}.name: duplicate entity`);
      seen.add(entry.name);
      if (entry.file !== tablePartPath(entry.name as MigrationEntityTable)) {
        errors.push(`${label}.file: must match the canonical table path`);
      }
      if (!isNonNegativeInt(entry.rowCount)) errors.push(`${label}.rowCount: must be a non-negative integer`);
      else entityRowCounts.set(entry.name, entry.rowCount);
      if (!isNonNegativeInt(entry.byteSize)) errors.push(`${label}.byteSize: must be a non-negative integer`);
      if (!isSha256(entry.sha256)) errors.push(`${label}.sha256: must be a lowercase SHA-256 hex digest`);
    }
    for (const table of MIGRATION_ENTITY_TABLES) {
      if (!seen.has(table)) errors.push(`entities: missing entity ${table}`);
    }
  }

  if (!Array.isArray(raw.assets)) {
    errors.push("assets: must be an array");
  } else {
    const seenFiles = new Set<string>();
    const seenIds = new Set<string>();
    for (let i = 0; i < raw.assets.length; i += 1) {
      const entry = raw.assets[i];
      const label = `assets[${i}]`;
      if (!isPlainObject(entry)) {
        errors.push(`${label}: must be an object`);
        continue;
      }
      if (!hasExactKeys(entry, ["id", "kind", "file", "mime", "byteSize", "sha256"])) {
        errors.push(`${label}: invalid fields`);
        continue;
      }
      if (!isUuid(entry.id)) errors.push(`${label}.id: must be a UUID`);
      else if (seenIds.has(entry.id)) errors.push(`${label}.id: duplicate asset id`);
      else seenIds.add(entry.id);
      if (typeof entry.kind !== "string" || !(ASSET_KINDS as readonly string[]).includes(entry.kind)) {
        errors.push(`${label}.kind: invalid value`);
      }
      if (
        typeof entry.file !== "string" ||
        !ASSET_PART_PATH_RE.test(entry.file) ||
        entry.file.includes("..")
      ) {
        errors.push(`${label}.file: invalid asset path`);
      } else if (seenFiles.has(entry.file)) {
        errors.push(`${label}.file: duplicate asset path`);
      } else {
        seenFiles.add(entry.file);
      }
      if (typeof entry.mime !== "string" || !(ASSET_MIMES as readonly string[]).includes(entry.mime)) {
        errors.push(`${label}.mime: invalid value`);
      }
      if (!isNonNegativeInt(entry.byteSize)) errors.push(`${label}.byteSize: must be a non-negative integer`);
      if (!isSha256(entry.sha256)) errors.push(`${label}.sha256: must be a lowercase SHA-256 hex digest`);
    }
  }

  if (!isPlainObject(raw.rowCounts)) {
    errors.push("rowCounts: must be an object");
  } else {
    const keys = Object.keys(raw.rowCounts);
    if (
      keys.length !== MIGRATION_ENTITY_TABLES.length ||
      MIGRATION_ENTITY_TABLES.some((table) => !Object.hasOwn(raw.rowCounts as object, table))
    ) {
      errors.push("rowCounts: must contain every v1 entity exactly once");
    }
    for (const table of MIGRATION_ENTITY_TABLES) {
      const value = (raw.rowCounts as Record<string, unknown>)[table];
      if (!isNonNegativeInt(value)) {
        errors.push(`rowCounts.${table}: must be a non-negative integer`);
      } else if (entityRowCounts.has(table) && entityRowCounts.get(table) !== value) {
        errors.push(`rowCounts.${table}: does not match entities rowCount`);
      }
    }
  }

  if (!isPlainObject(raw.checksum)) {
    errors.push("checksum: must be an object");
  } else if (!hasExactKeys(raw.checksum, ["algorithm", "total"])) {
    errors.push("checksum: invalid fields");
  } else {
    if (raw.checksum.algorithm !== "sha256") errors.push("checksum.algorithm: must be sha256");
    if (!isSha256(raw.checksum.total)) errors.push("checksum.total: must be a lowercase SHA-256 hex digest");
  }

  if (errors.length > 0) {
    return { ok: false, code: "schema_invalid", errors };
  }
  return { ok: true, manifest: raw as unknown as MigrationManifest };
}

export function assertValidManifest(raw: unknown): MigrationManifest {
  const result = validateManifest(raw);
  if (!result.ok) {
    throw new MigrationBundleError(
      result.code,
      result.code === "unsupported_format_version"
        ? "Unsupported migration bundle format version"
        : `Invalid migration bundle manifest: ${result.errors.slice(0, 3).join("; ")}`,
    );
  }
  return result.manifest;
}
