import { readFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";

export const MANIFEST_SCHEMA_FILE = new URL(
  "../schema/menvora-migration-bundle-v1.schema.json",
  import.meta.url,
);

export const BUNDLE_MANIFEST_SCHEMA_FROM_FILE: Record<string, unknown> = JSON.parse(
  readFileSync(MANIFEST_SCHEMA_FILE, "utf8"),
) as Record<string, unknown>;

const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateCompiled = ajv.compile(BUNDLE_MANIFEST_SCHEMA_FROM_FILE);

export type JsonSchemaValidationResult =
  | { ok: true }
  | { ok: false; errors: string[] };

/**
 * Validates a manifest against the published JSON Schema (draft 2020-12).
 * Error strings contain only JSON Pointer paths and keyword names, never input values.
 */
export function validateManifestJsonSchema(raw: unknown): JsonSchemaValidationResult {
  if (validateCompiled(raw)) return { ok: true };
  const errors = (validateCompiled.errors ?? []).slice(0, 20).map((error: { instancePath?: string; keyword?: string }) => {
    const path = error.instancePath || "/";
    return `${path}: ${error.keyword}`;
  });
  return { ok: false, errors: errors.length > 0 ? errors : ["manifest: schema validation failed"] };
}
