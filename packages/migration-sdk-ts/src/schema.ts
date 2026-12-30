import { ASSET_KINDS, ASSET_MIMES, MIGRATION_ENTITY_TABLES } from "./entities.js";
import {
  BUNDLE_CIPHER_ALGORITHM,
  BUNDLE_ENCRYPTION_MODE,
  BUNDLE_FORMAT_VERSION,
  BUNDLE_KDF_ALGORITHM,
  DEFAULT_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_KDF_MEMORY_KIB,
  MAX_KDF_PARALLELISM,
  MAX_KDF_TIME_COST,
  MIN_CHUNK_SIZE,
  MIN_KDF_MEMORY_KIB,
  SOURCE_PANELS,
} from "./manifest.js";

const UUID_PATTERN =
  "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";
const SHA256_PATTERN = "^[0-9a-f]{64}$";
const ISO_TIMESTAMP_PATTERN =
  "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,9})?Z$";

export const BUNDLE_MANIFEST_SCHEMA_ID =
  "https://router.menvorainterasia.com/schemas/menvora-migration-bundle-v1.schema.json";

/**
 * JSON Schema (draft 2020-12) for the plaintext manifest header of
 * `menvora-migration-bundle/1`. Keep in sync with validateManifest().
 */
export const BUNDLE_MANIFEST_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: BUNDLE_MANIFEST_SCHEMA_ID,
  title: "Menvora Migration Bundle v1 manifest",
  description:
    "Manifest header for menvora-migration-bundle/1. The header is authenticated as AAD for every encrypted payload chunk.",
  type: "object",
  additionalProperties: false,
  required: [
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
  ],
  properties: {
    formatVersion: { const: BUNDLE_FORMAT_VERSION },
    migrationId: { type: "string", pattern: UUID_PATTERN },
    createdAt: { type: "string", pattern: ISO_TIMESTAMP_PATTERN },
    source: {
      type: "object",
      additionalProperties: false,
      required: ["app", "appVersion", "schemaVersion", "tenantId", "tenantSlug"],
      properties: {
        app: { type: "string", minLength: 1 },
        appVersion: { type: "string", minLength: 1 },
        schemaVersion: { type: "string", minLength: 1 },
        tenantId: { type: "string", pattern: UUID_PATTERN },
        tenantSlug: { type: "string", pattern: "^[a-z0-9][a-z0-9-]{2,29}$" },
      },
    },
    metadata: {
      type: "object",
      additionalProperties: false,
      required: ["sourcePanel", "primaryDomain", "customDomains", "exportedBy", "exportedAt"],
      properties: {
        sourcePanel: { enum: [...SOURCE_PANELS] },
        sourceBaseUrl: { type: "string", minLength: 1 },
        primaryDomain: { type: "string", minLength: 1 },
        customDomains: {
          type: "array",
          uniqueItems: true,
          items: { type: "string", minLength: 1, pattern: "^[^/\\\\]+$" },
        },
        exportedBy: { type: "string", minLength: 1 },
        exportedAt: { type: "string", pattern: ISO_TIMESTAMP_PATTERN },
        notes: { type: "string" },
      },
    },
    entities: {
      type: "array",
      minItems: MIGRATION_ENTITY_TABLES.length,
      maxItems: MIGRATION_ENTITY_TABLES.length,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["name", "file", "rowCount", "byteSize", "sha256"],
        properties: {
          name: { enum: [...MIGRATION_ENTITY_TABLES] },
          file: { type: "string", pattern: "^tables/[a-z0-9_]+\\.jsonl$" },
          rowCount: { type: "integer", minimum: 0 },
          byteSize: { type: "integer", minimum: 0 },
          sha256: { type: "string", pattern: SHA256_PATTERN },
        },
      },
      allOf: MIGRATION_ENTITY_TABLES.map((table) => ({
        contains: {
          type: "object",
          required: ["name", "file"],
          properties: {
            name: { const: table },
            file: { const: `tables/${table}.jsonl` },
          },
        },
      })),
    },
    assets: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "kind", "file", "mime", "byteSize", "sha256"],
        properties: {
          id: { type: "string", pattern: UUID_PATTERN },
          kind: { enum: [...ASSET_KINDS] },
          file: { type: "string", pattern: "^assets/[A-Za-z0-9._-]+$" },
          mime: { enum: [...ASSET_MIMES] },
          byteSize: { type: "integer", minimum: 0 },
          sha256: { type: "string", pattern: SHA256_PATTERN },
        },
      },
    },
    rowCounts: {
      type: "object",
      additionalProperties: false,
      required: [...MIGRATION_ENTITY_TABLES],
      properties: Object.fromEntries(
        MIGRATION_ENTITY_TABLES.map((table) => [table, { type: "integer", minimum: 0 }]),
      ),
    },
    checksum: {
      type: "object",
      additionalProperties: false,
      required: ["algorithm", "total"],
      properties: {
        algorithm: { const: "sha256" },
        total: { type: "string", pattern: SHA256_PATTERN },
      },
    },
    encryption: {
      type: "object",
      additionalProperties: false,
      required: ["algorithm", "mode", "chunkSize", "chunkCount", "plaintextBytes", "kdf"],
      properties: {
        algorithm: { const: BUNDLE_CIPHER_ALGORITHM },
        mode: { const: BUNDLE_ENCRYPTION_MODE },
        chunkSize: {
          type: "integer",
          minimum: MIN_CHUNK_SIZE,
          maximum: MAX_CHUNK_SIZE,
          default: DEFAULT_CHUNK_SIZE,
        },
        chunkCount: { type: "integer", minimum: 0 },
        plaintextBytes: { type: "integer", minimum: 0 },
        kdf: {
          type: "object",
          additionalProperties: false,
          required: ["algorithm", "salt", "memoryKiB", "timeCost", "parallelism", "keyLength"],
          properties: {
            algorithm: { const: BUNDLE_KDF_ALGORITHM },
            salt: { type: "string", pattern: "^[A-Za-z0-9_-]{22}$" },
            memoryKiB: {
              type: "integer",
              minimum: MIN_KDF_MEMORY_KIB,
              maximum: MAX_KDF_MEMORY_KIB,
            },
            timeCost: { type: "integer", minimum: 1, maximum: MAX_KDF_TIME_COST },
            parallelism: { type: "integer", minimum: 1, maximum: MAX_KDF_PARALLELISM },
            keyLength: { const: 32 },
          },
        },
      },
    },
  },
} as const;
