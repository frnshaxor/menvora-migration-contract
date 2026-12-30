import {
  MIGRATION_ENTITY_TABLES,
  type MigrationEntityTable,
} from "./entities.js";
import { MigrationBundleError } from "./errors.js";
import {
  computeTotalChecksum,
  isPlainObject,
  parseJsonlRows,
  sha256Hex,
  validateManifest,
  type MigrationManifest,
} from "./manifest.js";

export const PAYLOAD_MAGIC = Buffer.from("MVBPAYL1", "ascii");
export const PAYLOAD_MAGIC_LENGTH = PAYLOAD_MAGIC.length;
const PATH_LENGTH_BYTES = 4;
const CONTENT_LENGTH_BYTES = 8;

export type BundlePart = {
  path: string;
  bytes: Buffer;
};

export type BundleValidationResult =
  | {
      ok: true;
      manifest: MigrationManifest;
      files: Map<string, Buffer>;
      tables: Record<MigrationEntityTable, Record<string, unknown>[]>;
      assets: Map<string, Buffer>;
    }
  | {
      ok: false;
      code:
        | "schema_invalid"
        | "unsupported_format_version"
        | "checksum_mismatch"
        | "invalid_payload"
        | "invariant_violation";
      errors: string[];
    };

/** Serializes parts in manifest order into the deterministic plaintext payload stream. */
export function packPayload(parts: readonly BundlePart[]): Buffer {
  const chunks: Buffer[] = [PAYLOAD_MAGIC];
  const seen = new Set<string>();
  for (const part of parts) {
    if (typeof part.path !== "string" || !part.path || part.path.includes("..") || part.path.includes("\\")) {
      throw new MigrationBundleError("invalid_argument", "Invalid payload part path");
    }
    if (seen.has(part.path)) {
      throw new MigrationBundleError("invalid_argument", "Duplicate payload part path");
    }
    seen.add(part.path);
    const pathBytes = Buffer.from(part.path, "utf8");
    if (pathBytes.length === 0 || pathBytes.length > 0xffff) {
      throw new MigrationBundleError("invalid_argument", "Invalid payload part path length");
    }
    const header = Buffer.alloc(PATH_LENGTH_BYTES + CONTENT_LENGTH_BYTES);
    header.writeUInt32BE(pathBytes.length, 0);
    header.writeBigUInt64BE(BigInt(part.bytes.byteLength), PATH_LENGTH_BYTES);
    chunks.push(header, pathBytes, part.bytes);
  }
  return Buffer.concat(chunks);
}

/** Parses the plaintext payload stream, rejecting truncation, trailing bytes, or duplicates. */
export function unpackPayload(payload: Uint8Array): Map<string, Buffer> {
  const buffer = Buffer.from(payload);
  if (buffer.length < PAYLOAD_MAGIC_LENGTH || !buffer.subarray(0, PAYLOAD_MAGIC_LENGTH).equals(PAYLOAD_MAGIC)) {
    throw new MigrationBundleError("invalid_payload", "Invalid bundle payload header");
  }
  let offset = PAYLOAD_MAGIC_LENGTH;
  const out = new Map<string, Buffer>();
  while (offset < buffer.length) {
    if (offset + PATH_LENGTH_BYTES + CONTENT_LENGTH_BYTES > buffer.length) {
      throw new MigrationBundleError("invalid_payload", "Truncated bundle payload part header");
    }
    const pathLength = buffer.readUInt32BE(offset);
    const contentLengthBig = buffer.readBigUInt64BE(offset + PATH_LENGTH_BYTES);
    offset += PATH_LENGTH_BYTES + CONTENT_LENGTH_BYTES;
    if (pathLength === 0 || pathLength > 0xffff || offset + pathLength > buffer.length) {
      throw new MigrationBundleError("invalid_payload", "Invalid bundle payload part path");
    }
    const path = buffer.subarray(offset, offset + pathLength).toString("utf8");
    offset += pathLength;
    if (!path || path.includes("..") || path.startsWith("/") || path.includes("\\")) {
      throw new MigrationBundleError("invalid_payload", "Invalid bundle payload part path");
    }
    if (out.has(path)) {
      throw new MigrationBundleError("invalid_payload", "Duplicate bundle payload part");
    }
    if (contentLengthBig > BigInt(buffer.length - offset)) {
      throw new MigrationBundleError("invalid_payload", "Truncated bundle payload part content");
    }
    const contentLength = Number(contentLengthBig);
    const bytes = Buffer.from(buffer.subarray(offset, offset + contentLength));
    offset += contentLength;
    out.set(path, bytes);
  }
  return out;
}

export function manifestParts(manifest: MigrationManifest): Array<{
  path: string;
  byteSize: number;
  sha256: string;
  kind: "entity" | "asset";
}> {
  return [
    ...manifest.entities.map((part) => ({
      path: part.file,
      byteSize: part.byteSize,
      sha256: part.sha256,
      kind: "entity" as const,
    })),
    ...manifest.assets.map((part) => ({
      path: part.file,
      byteSize: part.byteSize,
      sha256: part.sha256,
      kind: "asset" as const,
    })),
  ];
}

export function packManifestParts(manifest: MigrationManifest, files: ReadonlyMap<string, Uint8Array>): Buffer {
  const parts: BundlePart[] = manifestParts(manifest).map((part) => {
    const bytes = files.get(part.path);
    if (!bytes) throw new MigrationBundleError("invalid_payload", `Missing bundle part: ${part.path}`);
    return { path: part.path, bytes: Buffer.from(bytes) };
  });
  return packPayload(parts);
}

function checkAssetMagic(mime: string, bytes: Buffer): boolean {
  if (mime === "image/png") {
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    return bytes.length >= png.length && bytes.subarray(0, png.length).equals(png);
  }
  if (mime === "image/webp") {
    return (
      bytes.length >= 12 &&
      bytes.subarray(0, 4).toString("ascii") === "RIFF" &&
      bytes.subarray(8, 12).toString("ascii") === "WEBP"
    );
  }
  return false;
}

const DECIMAL_RE = /^-?[0-9]{1,18}$/;

function parseDecimalField(raw: unknown, field: string, label: string): bigint {
  if (typeof raw !== "string" || !DECIMAL_RE.test(raw)) {
    throw new MigrationBundleError("invariant_violation", `${label}: ${field} must be a decimal integer string`);
  }
  return BigInt(raw);
}

/**
 * Pure semantic validation of decrypted (or fixture) bundle contents:
 * manifest schema, exact part set, sizes/SHA-256, JSONL row counts, total checksum,
 * asset magic, and the member wallet = ledger invariant.
 */
export function validateBundle(
  rawManifest: unknown,
  files: ReadonlyMap<string, Uint8Array>,
): BundleValidationResult {
  const manifestResult = validateManifest(rawManifest);
  if (!manifestResult.ok) return manifestResult;
  const manifest = manifestResult.manifest;

  const expected = manifestParts(manifest);
  const expectedPaths = new Set(expected.map((part) => part.path));
  if (files.size !== expectedPaths.size) {
    const extra = [...files.keys()].filter((path) => !expectedPaths.has(path));
    const missing = [...expectedPaths].filter((path) => !files.has(path));
    const errors: string[] = [];
    if (missing.length > 0) errors.push(`missing parts: ${missing.join(", ")}`);
    if (extra.length > 0) errors.push(`unexpected parts: ${extra.join(", ")}`);
    return { ok: false, code: "invalid_payload", errors };
  }

  const normalizedFiles = new Map<string, Buffer>();
  const checksumParts: Buffer[] = [];
  const errors: string[] = [];

  for (const part of expected) {
    const raw = files.get(part.path);
    if (!raw) {
      errors.push(`${part.path}: missing part`);
      continue;
    }
    const bytes = Buffer.from(raw);
    if (bytes.byteLength !== part.byteSize) {
      errors.push(`${part.path}: byteSize mismatch`);
    }
    if (sha256Hex(bytes) !== part.sha256) {
      errors.push(`${part.path}: sha256 mismatch`);
    }
    normalizedFiles.set(part.path, bytes);
    checksumParts.push(bytes);
  }
  if (errors.length > 0) {
    const code = errors.some((error) => error.includes("sha256") || error.includes("byteSize"))
      ? "checksum_mismatch"
      : "invalid_payload";
    return { ok: false, code, errors };
  }

  const total = computeTotalChecksum(checksumParts);
  if (total !== manifest.checksum.total) {
    return { ok: false, code: "checksum_mismatch", errors: ["checksum.total: does not match bundle parts"] };
  }

  const tables = {} as Record<MigrationEntityTable, Record<string, unknown>[]>;
  for (const entity of manifest.entities) {
    const bytes = normalizedFiles.get(entity.file)!;
    let rows: Record<string, unknown>[];
    try {
      rows = parseJsonlRows(bytes, entity.file);
    } catch (error) {
      if (error instanceof MigrationBundleError) {
        return { ok: false, code: "invalid_payload", errors: [error.message] };
      }
      return { ok: false, code: "invalid_payload", errors: [`${entity.file}: invalid JSONL`] };
    }
    if (rows.length !== entity.rowCount) {
      errors.push(`${entity.file}: rowCount mismatch`);
    }
    tables[entity.name] = rows;
  }

  const assets = new Map<string, Buffer>();
  for (const asset of manifest.assets) {
    const bytes = normalizedFiles.get(asset.file)!;
    if (!checkAssetMagic(asset.mime, bytes)) {
      errors.push(`${asset.file}: asset magic does not match declared mime`);
    }
    assets.set(asset.id, bytes);
  }

  if (errors.length > 0) {
    return { ok: false, code: "invalid_payload", errors };
  }

  const invariantErrors = validateLedgerInvariants(tables);
  if (invariantErrors.length > 0) {
    return { ok: false, code: "invariant_violation", errors: invariantErrors };
  }

  return { ok: true, manifest, files: normalizedFiles, tables, assets };
}

/**
 * Verifies every member wallet equals the sum of its ledger rows (available = sum amount,
 * reserved = sum reserved_delta), balances never go negative, per-row balance_after /
 * reserved_after / wallet_version match the running ledger, and final row matches wallet.
 */
export function validateLedgerInvariants(
  tables: Pick<Record<MigrationEntityTable, Record<string, unknown>[]>, "member_wallets" | "member_ledger_transactions">,
): string[] {
  const errors: string[] = [];
  const wallets = new Map<string, { available: bigint; reserved: bigint; version: bigint }>();

  for (let i = 0; i < tables.member_wallets.length; i += 1) {
    const row = tables.member_wallets[i]!;
    const label = `member_wallets[${i}]`;
    if (typeof row.member_id !== "string" || row.member_id.length === 0) {
      errors.push(`${label}: missing member_id`);
      continue;
    }
    if (wallets.has(row.member_id)) {
      errors.push(`${label}: duplicate wallet for member`);
      continue;
    }
    try {
      const available = parseDecimalField(row.available_balance, "available_balance", label);
      const reserved = parseDecimalField(row.reserved_balance, "reserved_balance", label);
      const version = parseDecimalField(row.version, "version", label);
      if (available < 0n) errors.push(`${label}: available_balance must be non-negative`);
      if (reserved < 0n) errors.push(`${label}: reserved_balance must be non-negative`);
      if (version < 0n) errors.push(`${label}: version must be non-negative`);
      wallets.set(row.member_id, { available, reserved, version });
    } catch (error) {
      if (error instanceof MigrationBundleError) errors.push(error.message);
    }
  }

  const running = new Map<
    string,
    { available: bigint; reserved: bigint; version: bigint; seen: number }
  >();
  const ledgerRows = tables.member_ledger_transactions;

  for (let i = 0; i < ledgerRows.length; i += 1) {
    const row = ledgerRows[i]!;
    const label = `member_ledger_transactions[${i}]`;
    if (typeof row.member_id !== "string" || !wallets.has(row.member_id)) {
      errors.push(`${label}: member_id has no wallet`);
      continue;
    }
    try {
      const amount = parseDecimalField(row.amount, "amount", label);
      const reservedDelta = parseDecimalField(row.reserved_delta, "reserved_delta", label);
      const balanceAfter = parseDecimalField(row.balance_after, "balance_after", label);
      const reservedAfter = parseDecimalField(row.reserved_after, "reserved_after", label);
      const walletVersion = parseDecimalField(row.wallet_version, "wallet_version", label);
      const state = running.get(row.member_id) ?? { available: 0n, reserved: 0n, version: 0n, seen: 0 };
      state.available += amount;
      state.reserved += reservedDelta;
      state.version += 1n;
      state.seen += 1;
      running.set(row.member_id, state);
      if (state.available < 0n) errors.push(`${label}: running available balance became negative`);
      if (state.reserved < 0n) errors.push(`${label}: running reserved balance became negative`);
      if (balanceAfter !== state.available) errors.push(`${label}: balance_after mismatch`);
      if (reservedAfter !== state.reserved) errors.push(`${label}: reserved_after mismatch`);
      if (walletVersion !== state.version) errors.push(`${label}: wallet_version mismatch`);
    } catch (error) {
      if (error instanceof MigrationBundleError) errors.push(error.message);
    }
  }

  let walletIndex = 0;
  for (const [memberId, wallet] of wallets) {
    const state = running.get(memberId) ?? { available: 0n, reserved: 0n, version: 0n, seen: 0 };
    if (wallet.available !== state.available) {
      errors.push(`member_wallets[${walletIndex}]: available_balance does not equal ledger sum`);
    }
    if (wallet.reserved !== state.reserved) {
      errors.push(`member_wallets[${walletIndex}]: reserved_balance does not equal ledger reserved sum`);
    }
    if (wallet.version !== state.version) {
      errors.push(`member_wallets[${walletIndex}]: version does not equal ledger entry count`);
    }
    walletIndex += 1;
  }

  return errors;
}

export function assertValidBundle(
  rawManifest: unknown,
  files: ReadonlyMap<string, Uint8Array>,
): Extract<BundleValidationResult, { ok: true }> {
  const result = validateBundle(rawManifest, files);
  if (!result.ok) {
    throw new MigrationBundleError(
      result.code,
      `Invalid migration bundle: ${result.errors.slice(0, 3).join("; ")}`,
    );
  }
  return result;
}

export function allEntityTablesPresent(
  tables: Partial<Record<MigrationEntityTable, unknown>>,
): tables is Record<MigrationEntityTable, unknown> {
  return MIGRATION_ENTITY_TABLES.every((table) => Object.hasOwn(tables, table));
}

export function isJsonObjectRecord(value: unknown): value is Record<string, unknown> {
  return isPlainObject(value);
}
