export type MigrationBundleErrorCode =
  | "invalid_argument"
  | "invalid_bundle"
  | "unsupported_format_version"
  | "schema_invalid"
  | "decryption_failed"
  | "checksum_mismatch"
  | "invalid_payload"
  | "invariant_violation";

/**
 * Every message is intentionally generic: never attach the owner passphrase, plaintext
 * secrets, serialized rows, ciphertext, or crypto library errors to this error.
 */
export class MigrationBundleError extends Error {
  readonly code: MigrationBundleErrorCode;

  constructor(code: MigrationBundleErrorCode, message: string) {
    super(message);
    this.name = "MigrationBundleError";
    this.code = code;
  }
}

export function fail(code: MigrationBundleErrorCode, message: string): never {
  throw new MigrationBundleError(code, message);
}
