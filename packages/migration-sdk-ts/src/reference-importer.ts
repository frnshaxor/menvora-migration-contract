import { createHash } from "node:crypto";
import type { DecryptedBundle } from "./crypto.js";
import { MIGRATION_ENTITY_TABLES, type MigrationEntityTable } from "./entities.js";

export type ImportMode = "merge" | "replace";

export type ImportConflict = {
  severity: "blocking" | "warning" | "info";
  code: string;
  table?: string;
  key?: string;
  message: string;
  sourceId?: string;
  targetId?: string;
};

export type ImportCheck = {
  id: string;
  label: string;
  status: "pass" | "warning" | "fail";
  message: string;
};

export type MemberReconciliation = {
  memberId: string | null;
  memberRef: string | null;
  emailMasked: string | null;
  existingAvailable: string;
  existingReserved: string;
  existingLedgerRows: number;
  incomingAvailable: string;
  incomingReserved: string;
  incomingLedgerRows: number;
  finalAvailable: string;
  finalReserved: string;
  finalLedgerRows: number;
  ledgerRowsAdded: number;
  ledgerRowsSkipped: number;
  status: "ok" | "failed";
};

export type ExampleAsset = {
  id: string;
  kind: string;
  mime: string;
  sha256: string;
  byteSize: number;
  contentBase64: string;
};

export type ExampleWallet = {
  id: string;
  availableBalance: string;
  reservedBalance: string;
  version: string;
  createdAt: string | null;
  updatedAt: string | null;
};

export type ExampleMember = {
  id: string;
  memberRef?: string | null;
  email?: string | null;
  name?: string | null;
  status?: string | null;
  passwordHash?: string | null;
  totpSecretEnc?: string | null;
  totpEnabled?: boolean;
  referralCode?: string | null;
  referredByMemberId?: string | null;
  emailVerifiedAt?: string | null;
  turnstileOk?: boolean;
  deletedAt?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
  wallet: ExampleWallet | null;
  ledger: Array<Record<string, unknown>>;
  apiKeys: Array<Record<string, unknown>>;
  [key: string]: unknown;
};

export type ExampleSchema = {
  schemaVersion: "example-ts-panel/1";
  migrationId: string | null;
  appliedMigrationIds: string[];
  panelLicense: string | null;
  tenant: {
    settings: Record<string, unknown> | null;
    branding: Record<string, unknown> | null;
    emailSettings: Record<string, unknown> | null;
    referralRules: Record<string, unknown> | null;
  };
  staff: Array<Record<string, unknown>>;
  members: ExampleMember[];
  aliases: Array<Record<string, unknown>>;
  sellPrices: Array<Record<string, unknown>>;
  plans: Array<Record<string, unknown>>;
  purchases: Array<Record<string, unknown>>;
  entitlements: Array<Record<string, unknown>>;
  vouchers: Array<Record<string, unknown>>;
  redemptions: Array<Record<string, unknown>>;
  referralRewards: Array<Record<string, unknown>>;
  announcements: Array<Record<string, unknown>>;
  dismissals: Array<Record<string, unknown>>;
  assetRows: Array<Record<string, unknown>>;
  assets: ExampleAsset[];
  domains: Array<Record<string, unknown>>;
  webhookEndpoints: Array<Record<string, unknown>>;
  webhookDeliveries: Array<Record<string, unknown>>;
  inboundWebhooks: Array<Record<string, unknown>>;
  paymentGateways: Array<Record<string, unknown>>;
  paymentTransactions: Array<Record<string, unknown>>;
  credentials: Array<Record<string, unknown>>;
  notifications: Array<Record<string, unknown>>;
  requestLogs: Array<Record<string, unknown>>;
  auditLogs: Array<Record<string, unknown>>;
  lastReport: ImportReport | null;
};

export type ImportReport = {
  ok: boolean;
  canCommit: boolean;
  mode: ImportMode;
  migrationId: string;
  formatVersion: string;
  checksum: { algorithm: string; total: string };
  rowCounts: Record<string, number>;
  storedCounts: Record<string, number>;
  checks: ImportCheck[];
  conflicts: ImportConflict[];
  membersReconciliation: MemberReconciliation[];
  assets: { count: number; totalBytes: number; skippedPlatformDomains: number };
  secrets: {
    reencrypted: Record<string, number>;
    passthrough: Record<string, number>;
    total: number;
  };
  replace: { requiresExtraConfirmation: boolean; backupRetentionDays: number };
  alreadyImported: boolean;
  summary: string;
};

export type ExampleImportPlan = {
  report: ImportReport;
  state: ExampleSchema;
  applied: boolean;
};

export type ExampleImportOptions = {
  confirmReplace?: boolean;
  confirmation?: string;
  now?: string;
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH_RE = /^[0-9a-f]{64}$/;
const PASSWORD_HASH_RE = /^\$(argon2(id|i|d)|2[aby])\$/;
const PLATFORM_SUBDOMAIN_SUFFIX = ".menvorainterasia.com";
const SECRET_PLAINTEXT_FIELDS = new Set(["totp_secret", "api_key", "secrets", "secret"]);
const PROVIDERS = new Set(["popayment", "midtrans", "qris_static", "menvora_gateway", "external"]);

type Row = Record<string, unknown>;

export function emptyExampleSchema(): ExampleSchema {
  return {
    schemaVersion: "example-ts-panel/1",
    migrationId: null,
    appliedMigrationIds: [],
    panelLicense: null,
    tenant: { settings: null, branding: null, emailSettings: null, referralRules: null },
    staff: [],
    members: [],
    aliases: [],
    sellPrices: [],
    plans: [],
    purchases: [],
    entitlements: [],
    vouchers: [],
    redemptions: [],
    referralRewards: [],
    announcements: [],
    dismissals: [],
    assetRows: [],
    assets: [],
    domains: [],
    webhookEndpoints: [],
    webhookDeliveries: [],
    inboundWebhooks: [],
    paymentGateways: [],
    paymentTransactions: [],
    credentials: [],
    notifications: [],
    requestLogs: [],
    auditLogs: [],
    lastReport: null,
  };
}

function isRecord(value: unknown): value is Row {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function str(value: unknown): string {
  return value === null || value === undefined ? "" : String(value);
}

function lower(value: unknown): string {
  return str(value).toLowerCase();
}

function normalizeUuid(value: unknown): string | null {
  return typeof value === "string" && UUID_RE.test(value) ? value.toLowerCase() : null;
}

function camelCaseKey(key: string): string {
  return key.replace(/_([a-z0-9])/g, (_, ch: string) => ch.toUpperCase());
}

function camelizeValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(camelizeValue);
  if (isRecord(value)) {
    const out: Row = {};
    for (const [key, item] of Object.entries(value)) out[camelCaseKey(key)] = camelizeValue(item);
    return out;
  }
  return value;
}

function toRow(source: Row): Row {
  const out: Row = {};
  for (const [key, value] of Object.entries(source)) {
    if (SECRET_PLAINTEXT_FIELDS.has(key)) continue;
    out[camelCaseKey(key)] = camelizeValue(value);
  }
  return out;
}

function maskedEmail(value: unknown): string | null {
  if (typeof value !== "string" || !value.includes("@")) return null;
  const [local, domain] = value.split("@");
  return `${local && local.length > 0 ? local[0] : "*"}***@${domain}`;
}

function isPlatformSubdomain(row: Row): boolean {
  return lower(row.kind) === "subdomain" && lower(row.hostname).endsWith(PLATFORM_SUBDOMAIN_SUFFIX);
}

function big(value: unknown): bigint | null {
  if (typeof value === "string" && /^-?[0-9]+$/.test(value)) return BigInt(value);
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  return null;
}

function iso(value: unknown): string | null {
  if (value === null || value === undefined || value === "") return null;
  const date = new Date(String(value));
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function cloneState(state: ExampleSchema): ExampleSchema {
  return JSON.parse(JSON.stringify(state)) as ExampleSchema;
}

function byId(rows: Array<Record<string, unknown>>): Map<string, Record<string, unknown>> {
  const map = new Map<string, Record<string, unknown>>();
  for (const row of rows) {
    const id = normalizeUuid(row.id);
    if (id) map.set(id, row);
  }
  return map;
}

function credentialHashConflicts(bundle: DecryptedBundle): ImportConflict[] {
  const conflicts: ImportConflict[] = [];
  const block = (table: string, message: string, sourceId?: string) =>
    conflicts.push({
      severity: "blocking",
      code: "credential_hash_incompatible",
      table,
      message,
      ...(sourceId ? { sourceId } : {}),
    });
  for (const row of bundle.tables.staff_users) {
    if (typeof row.password_hash !== "string" || !PASSWORD_HASH_RE.test(row.password_hash)) {
      block("staff_users", "Hash password staf tidak dikenali", normalizeUuid(row.id) ?? undefined);
    }
  }
  for (const row of bundle.tables.member_users) {
    if (typeof row.password_hash !== "string" || !PASSWORD_HASH_RE.test(row.password_hash)) {
      block("member_users", "Hash password member tidak dikenali", normalizeUuid(row.id) ?? undefined);
    }
  }
  for (const row of bundle.tables.member_api_keys) {
    if (
      typeof row.key_hash !== "string" ||
      !HASH_RE.test(row.key_hash) ||
      typeof row.prefix !== "string" ||
      !row.prefix ||
      typeof row.key_suffix !== "string"
    ) {
      block("member_api_keys", "Hash/prefix API key member tidak kompatibel", normalizeUuid(row.id) ?? undefined);
    }
  }
  return conflicts;
}

function secretCompatibility(bundle: DecryptedBundle): {
  conflicts: ImportConflict[];
  reencrypted: Record<string, number>;
  passthrough: Record<string, number>;
  total: number;
} {
  const conflicts: ImportConflict[] = [];
  const keys = [
    "staffTotp",
    "memberTotp",
    "emailApiKey",
    "paymentGateway",
    "webhookSecret",
    "centralCredential",
  ];
  const reencrypted = Object.fromEntries(keys.map((key) => [key, 0])) as Record<string, number>;
  const passthrough = Object.fromEntries(keys.map((key) => [key, 0])) as Record<string, number>;
  const block = (table: string, message: string) =>
    conflicts.push({ severity: "blocking", code: "secret_incompatible", table, message });

  for (const row of bundle.tables.staff_users) {
    if (typeof row.totp_secret === "string" && row.totp_secret.length > 0) {
      if (row.totp_secret.length < 8 || /[\u0000-\u001f\u007f]/.test(row.totp_secret)) {
        block("staff_users", "Secret TOTP staf tidak kompatibel untuk dienkripsi ulang");
      } else reencrypted.staffTotp! += 1;
    } else if (typeof row.totp_secret_enc === "string" && row.totp_secret_enc.length > 0) {
      passthrough.staffTotp! += 1;
    } else if (row.totp_enabled === true) {
      block("staff_users", "Staf dengan 2FA aktif tidak memiliki secret TOTP");
    }
  }
  for (const row of bundle.tables.member_users) {
    if (typeof row.totp_secret === "string" && row.totp_secret.length > 0) {
      if (row.totp_secret.length < 8 || /[\u0000-\u001f\u007f]/.test(row.totp_secret)) {
        block("member_users", "Secret TOTP member tidak kompatibel untuk dienkripsi ulang");
      } else reencrypted.memberTotp! += 1;
    } else if (typeof row.totp_secret_enc === "string" && row.totp_secret_enc.length > 0) {
      passthrough.memberTotp! += 1;
    } else if (row.totp_enabled === true) {
      block("member_users", "Member dengan 2FA aktif tidak memiliki secret TOTP");
    }
  }
  for (const row of bundle.tables.tenant_email_settings) {
    if (typeof row.api_key === "string" && row.api_key.trim().length > 0) reencrypted.emailApiKey! += 1;
    else if (typeof row.api_key_enc === "string" && row.api_key_enc.length > 0) passthrough.emailApiKey! += 1;
    else if (row.enabled === true) block("tenant_email_settings", "Pengaturan email aktif tidak memiliki API key");
  }
  for (const row of bundle.tables.tenant_payment_gateways) {
    const provider = str(row.provider);
    if (!PROVIDERS.has(provider)) {
      block("tenant_payment_gateways", "Provider payment gateway tidak dikenal");
      continue;
    }
    if (row.secrets !== undefined && row.secrets !== null) {
      if (!isRecord(row.secrets) || !Object.values(row.secrets).every((item) => typeof item === "string")) {
        block("tenant_payment_gateways", "Struktur secret payment gateway tidak kompatibel");
      } else reencrypted.paymentGateway! += 1;
    } else if (typeof row.secret_enc === "string" && row.secret_enc.length > 0) {
      passthrough.paymentGateway! += 1;
    } else if (row.enabled === true && (provider === "midtrans" || provider === "popayment")) {
      block("tenant_payment_gateways", "Payment gateway aktif tidak memiliki secret");
    }
  }
  for (const row of bundle.tables.webhook_endpoints) {
    if (typeof row.secret === "string" && row.secret.length > 0) reencrypted.webhookSecret! += 1;
    else if (typeof row.secret_enc === "string" && row.secret_enc.length > 0) passthrough.webhookSecret! += 1;
    else block("webhook_endpoints", "Endpoint webhook tidak memiliki secret");
  }
  for (const row of bundle.tables.reseller_credentials) {
    if (typeof row.secret === "string" && row.secret.length > 0) reencrypted.centralCredential! += 1;
    else if (typeof row.secret_enc === "string" && row.secret_enc.length > 0) passthrough.centralCredential! += 1;
    else block("reseller_credentials", "Kredensial pusat tidak memiliki secret");
  }
  const total = Object.values(reencrypted).reduce((sum, value) => sum + value, 0);
  return { conflicts, reencrypted, passthrough, total };
}

function foreignKeyConflicts(bundle: DecryptedBundle): ImportConflict[] {
  const conflicts: ImportConflict[] = [];
  const ids = new Map<MigrationEntityTable, Set<string>>();
  for (const table of MIGRATION_ENTITY_TABLES) {
    ids.set(
      table,
      new Set(
        bundle.tables[table]
          .map((row) => normalizeUuid(row.id))
          .filter((value): value is string => value !== null),
      ),
    );
  }
  const block = (table: string, field: string, message: string, sourceId?: string) =>
    conflicts.push({
      severity: "blocking",
      code: "foreign_key_missing",
      table,
      key: field,
      message,
      ...(sourceId ? { sourceId } : {}),
    });
  const check = (
    table: MigrationEntityTable,
    row: Row,
    field: string,
    parent: MigrationEntityTable,
    nullable = false,
  ) => {
    const value = row[field];
    if (value === null || value === undefined || value === "") {
      if (!nullable) block(table, field, `Referensi ${field} wajib diisi`, normalizeUuid(row.id) ?? undefined);
      return;
    }
    const id = normalizeUuid(value);
    if (!id || !ids.get(parent)?.has(id)) {
      block(table, field, `Referensi ${field} tidak ditemukan di ${parent}`, normalizeUuid(row.id) ?? undefined);
    }
  };
  for (const row of bundle.tables.member_users) {
    check("member_users", row, "referred_by_member_id", "member_users", true);
  }
  for (const row of bundle.tables.member_wallets) check("member_wallets", row, "member_id", "member_users");
  for (const row of bundle.tables.member_ledger_transactions) {
    check("member_ledger_transactions", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.member_api_keys) check("member_api_keys", row, "member_id", "member_users");
  for (const row of bundle.tables.plan_purchases) {
    check("plan_purchases", row, "plan_id", "plans");
    check("plan_purchases", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.member_entitlements) {
    check("member_entitlements", row, "plan_id", "plans");
    check("member_entitlements", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.voucher_redemptions) {
    check("voucher_redemptions", row, "voucher_id", "vouchers");
    check("voucher_redemptions", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.referral_rewards) {
    check("referral_rewards", row, "referrer_member_id", "member_users");
    check("referral_rewards", row, "referee_member_id", "member_users");
  }
  for (const row of bundle.tables.announcement_dismissals) {
    check("announcement_dismissals", row, "announcement_id", "announcements");
    check("announcement_dismissals", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.tenant_branding) {
    for (const field of ["logo_asset_id", "favicon_asset_id", "og_asset_id"]) {
      check("tenant_branding", row, field, "assets", true);
    }
  }
  for (const row of bundle.tables.webhook_deliveries) {
    check("webhook_deliveries", row, "endpoint_id", "webhook_endpoints");
  }
  for (const row of bundle.tables.payment_transactions) {
    check("payment_transactions", row, "member_id", "member_users");
  }
  for (const row of bundle.tables.notifications) check("notifications", row, "member_id", "member_users", true);
  for (const row of bundle.tables.request_logs) {
    check("request_logs", row, "member_id", "member_users", true);
    check("request_logs", row, "member_key_id", "member_api_keys", true);
  }
  return conflicts;
}

function bundleUniquenessConflicts(bundle: DecryptedBundle): ImportConflict[] {
  const conflicts: ImportConflict[] = [];
  const seen = new Set<string>();
  const add = (table: string, key: string, value: unknown) => {
    if (value === null || value === undefined || value === "") return;
    const composite = `${table}:${key}:${lower(value)}`;
    if (seen.has(composite)) {
      conflicts.push({
        severity: "blocking",
        code: "duplicate_natural_key",
        table,
        key,
        message: `Natural key ganda di bundle pada ${table}.${key}`,
      });
    } else seen.add(composite);
  };
  for (const row of bundle.tables.staff_users) add("staff_users", "email", row.email);
  for (const row of bundle.tables.member_users) {
    add("member_users", "email", row.email);
    add("member_users", "member_ref", row.member_ref);
    add("member_users", "referral_code", row.referral_code);
  }
  for (const row of bundle.tables.member_api_keys) {
    add("member_api_keys", "prefix", row.prefix);
    add("member_api_keys", "key_hash", row.key_hash);
  }
  for (const row of bundle.tables.model_aliases) add("model_aliases", "alias", row.alias);
  for (const row of bundle.tables.model_sell_prices) add("model_sell_prices", "model_public_id", row.model_public_id);
  for (const row of bundle.tables.plans) add("plans", "code", row.code);
  for (const row of bundle.tables.vouchers) add("vouchers", "code_hash", row.code_hash);
  for (const row of bundle.tables.announcements) add("announcements", "slug", row.slug);
  for (const row of bundle.tables.tenant_payment_gateways) add("tenant_payment_gateways", "provider", row.provider);
  for (const row of bundle.tables.reseller_credentials) add("reseller_credentials", "kind", row.kind);
  for (const row of bundle.tables.inbound_payment_webhooks) {
    add("inbound_payment_webhooks", "gateway_event", `${str(row.gateway)}:${str(row.event_id)}`);
  }
  for (const row of bundle.tables.webhook_deliveries) {
    add("webhook_deliveries", "endpoint_idempotency", `${lower(row.endpoint_id)}:${str(row.idempotency_key)}`);
  }
  const customDomains = bundle.tables.tenant_domains.filter((row) => !isPlatformSubdomain(row));
  const hosts = new Set<string>();
  let primaries = 0;
  for (const row of customDomains) {
    const host = lower(row.hostname);
    if (hosts.has(host)) {
      conflicts.push({
        severity: "blocking",
        code: "duplicate_natural_key",
        table: "tenant_domains",
        key: "hostname",
        message: "Hostname domain ganda di bundle",
      });
    }
    hosts.add(host);
    if (row.is_primary === true) primaries += 1;
  }
  if (primaries > 1) {
    conflicts.push({
      severity: "blocking",
      code: "multiple_primary_domains",
      table: "tenant_domains",
      message: "Bundle memiliki lebih dari satu domain utama",
    });
  }
  for (const table of ["tenant_settings", "tenant_branding", "referral_rules", "tenant_email_settings"] as const) {
    if (bundle.tables[table].length > 1) {
      conflicts.push({
        severity: "blocking",
        code: "duplicate_singleton_row",
        table,
        message: `Tabel ${table} hanya boleh berisi satu baris`,
      });
    }
  }
  return conflicts;
}

function assetConflicts(bundle: DecryptedBundle): ImportConflict[] {
  const conflicts: ImportConflict[] = [];
  const manifestAssets = new Map(bundle.manifest.assets.map((asset) => [lower(asset.id), asset]));
  const assetRows = new Set<string>();
  for (const asset of bundle.manifest.assets) {
    const bytes = bundle.assets.get(asset.id) ?? bundle.assets.get(lower(asset.id));
    if (!bytes) {
      conflicts.push({
        severity: "blocking",
        code: "asset_missing",
        table: "assets",
        message: "Berkas aset tidak ditemukan di payload bundle",
        sourceId: lower(asset.id),
      });
      continue;
    }
    const digest = createHash("sha256").update(bytes).digest("hex");
    if (digest !== asset.sha256 || bytes.length !== asset.byteSize) {
      conflicts.push({
        severity: "blocking",
        code: "asset_checksum_mismatch",
        table: "assets",
        message: "Checksum atau ukuran aset tidak cocok",
        sourceId: lower(asset.id),
      });
    }
  }
  for (const row of bundle.tables.assets) {
    const id = normalizeUuid(row.id);
    if (!id) {
      conflicts.push({
        severity: "blocking",
        code: "invalid_row_id",
        table: "assets",
        message: "Baris aset tidak memiliki id yang valid",
      });
      continue;
    }
    assetRows.add(id);
    const manifestAsset = manifestAssets.get(id);
    const bytes = bundle.assets.get(str(row.id)) ?? bundle.assets.get(id);
    if (!manifestAsset || !bytes) {
      conflicts.push({
        severity: "blocking",
        code: "asset_missing",
        table: "assets",
        message: "Aset tidak memiliki berkas di payload bundle",
        sourceId: id,
      });
      continue;
    }
    const digest = createHash("sha256").update(bytes).digest("hex");
    if (
      str(row.sha256).toLowerCase() !== digest ||
      manifestAsset.sha256 !== digest ||
      String(row.byte_size) !== String(bytes.length) ||
      str(row.mime) !== manifestAsset.mime
    ) {
      conflicts.push({
        severity: "blocking",
        code: "asset_checksum_mismatch",
        table: "assets",
        message: "Checksum/ukuran/mime aset tidak cocok",
        sourceId: id,
      });
    }
  }
  for (const [id] of manifestAssets) {
    if (!assetRows.has(id)) {
      conflicts.push({
        severity: "blocking",
        code: "asset_row_missing",
        table: "assets",
        message: "Manifest aset tidak memiliki baris di tabel assets",
        sourceId: id,
      });
    }
  }
  return conflicts;
}

type InternalPlan = {
  report: ImportReport;
  state: ExampleSchema;
  applied: boolean;
};

function normalizeTarget(input: ExampleSchema | null | undefined): ExampleSchema {
  if (!input) return emptyExampleSchema();
  const base = emptyExampleSchema();
  return { ...base, ...cloneState({ ...base, ...input }) };
}

/**
 * Dry-run + mapping planner for the TypeScript example panel schema.
 * Pure function: never mutates `target`. `mode` follows the public import contract.
 */
export function planExampleImport(
  bundle: DecryptedBundle,
  targetInput: ExampleSchema | null | undefined,
  mode: ImportMode,
  options: ExampleImportOptions = {},
): InternalPlan {
  const target = normalizeTarget(targetInput);
  const conflicts: ImportConflict[] = [];
  const add = (
    severity: ImportConflict["severity"],
    code: string,
    message: string,
    extra: Partial<ImportConflict> = {},
  ) => conflicts.push({ severity, code, message, ...extra });
  const block = (code: string, message: string, extra: Partial<ImportConflict> = {}) =>
    add("blocking", code, message, extra);
  const relinked: Record<string, number> = {};
  const relink = (table: string, sourceId: string, targetId: string, key: string, message: string) => {
    relinked[table] = (relinked[table] ?? 0) + 1;
    add("warning", "natural_key_relink", message, { table, key, sourceId, targetId });
  };

  const alreadyImported = target.appliedMigrationIds.includes(bundle.manifest.migrationId);
  if (alreadyImported) {
    const report: ImportReport = {
      ok: true,
      canCommit: true,
      mode,
      migrationId: bundle.manifest.migrationId,
      formatVersion: bundle.manifest.formatVersion,
      checksum: bundle.manifest.checksum,
      rowCounts: { ...bundle.manifest.rowCounts },
      storedCounts: storedCounts(target),
      checks: [
        {
          id: "idempotency",
          label: "Idempotensi migrationId",
          status: "pass",
          message: "Migrasi dengan migrationId ini sudah pernah di-commit; tidak ada data yang ditulis ulang",
        },
      ],
      conflicts: [],
      membersReconciliation: [],
      assets: {
        count: bundle.manifest.assets.length,
        totalBytes: bundle.manifest.assets.reduce((sum, asset) => sum + asset.byteSize, 0),
        skippedPlatformDomains: 0,
      },
      secrets: { reencrypted: {}, passthrough: {}, total: 0 },
      replace: { requiresExtraConfirmation: mode === "replace", backupRetentionDays: 7 },
      alreadyImported: true,
      summary: "Migrasi sudah pernah di-commit; hasil sebelumnya dikembalikan tanpa menulis ulang data.",
    };
    return { report, state: target, applied: false };
  }

  for (const table of MIGRATION_ENTITY_TABLES) {
    const actual = bundle.tables[table].length;
    if (bundle.manifest.rowCounts[table] !== actual) {
      block("row_count_mismatch", `Jumlah baris ${table} tidak cocok dengan manifest`, { table });
    }
  }
  const staffOwners = bundle.tables.staff_users.filter(
    (row) => str(row.role) === "owner" && str(row.status) === "active",
  );
  if (staffOwners.length === 0) {
    block("owner_missing", "Bundle tidak memiliki akun owner aktif", { table: "staff_users" });
  }
  const secretCheck = secretCompatibility(bundle);
  conflicts.push(...secretCheck.conflicts);
  conflicts.push(...credentialHashConflicts(bundle));
  conflicts.push(...foreignKeyConflicts(bundle));
  conflicts.push(...bundleUniquenessConflicts(bundle));
  conflicts.push(...assetConflicts(bundle));

  if (mode === "replace" && options.confirmReplace !== true && options.confirmation !== "REPLACE") {
    add("warning", "replace_requires_confirmation", "Mode replace memerlukan konfirmasi tambahan (confirmReplace/REPLACE)", {
      table: "import",
    });
  }

  const skippedPlatformDomains = bundle.tables.tenant_domains.filter((row) => isPlatformSubdomain(row)).length;
  if (skippedPlatformDomains > 0) {
    add(
      "warning",
      "platform_subdomain_skipped",
      "Subdomain platform tidak diaktifkan sebagai domain panel tujuan",
      { table: "tenant_domains", key: "kind" },
    );
  }

  const idMaps = Object.fromEntries(MIGRATION_ENTITY_TABLES.map((table) => [table, new Map<string, string>()])) as Record<
    MigrationEntityTable,
    Map<string, string>
  >;
  const mapId = (table: MigrationEntityTable, value: unknown): unknown => {
    if (value === null || value === undefined) return value;
    const key = lower(value);
    return idMaps[table].get(key) ?? value;
  };

  const targetStaff = byId(target.staff);
  const targetMembers = byId(target.members);
  const targetAliases = byId(target.aliases);
  const targetSellPrices = byId(target.sellPrices);
  const targetPlans = byId(target.plans);
  const targetPurchases = byId(target.purchases);
  const targetEntitlements = byId(target.entitlements);
  const targetVouchers = byId(target.vouchers);
  const targetRedemptions = byId(target.redemptions);
  const targetRewards = byId(target.referralRewards);
  const targetAnnouncements = byId(target.announcements);
  const targetDismissals = byId(target.dismissals);
  const targetAssets = byId(target.assetRows);
  const targetDomains = byId(target.domains);
  const targetEndpoints = byId(target.webhookEndpoints);
  const targetDeliveries = byId(target.webhookDeliveries);
  const targetInbound = byId(target.inboundWebhooks);
  const targetGateways = byId(target.paymentGateways);
  const targetPayments = byId(target.paymentTransactions);
  const targetCredentials = byId(target.credentials);
  const targetRequests = byId(target.requestLogs);
  const targetMembersByEmail = new Map<string, Row[]>();
  const targetMembersByRef = new Map<string, Row[]>();
  const targetMembersByReferral = new Map<string, Row[]>();
  for (const row of target.members) {
    const email = lower(row.email);
    if (email) targetMembersByEmail.set(email, [...(targetMembersByEmail.get(email) ?? []), row]);
    const ref = str(row.memberRef);
    if (ref) targetMembersByRef.set(ref, [...(targetMembersByRef.get(ref) ?? []), row]);
    const referral = row.referralCode ? str(row.referralCode) : "";
    if (referral) targetMembersByReferral.set(referral, [...(targetMembersByReferral.get(referral) ?? []), row]);
  }
  const targetStaffByEmail = new Map<string, Row[]>();
  for (const row of target.staff) {
    const email = lower(row.email);
    if (email) targetStaffByEmail.set(email, [...(targetStaffByEmail.get(email) ?? []), row]);
  }

  // Resolve ID remapping in dependency order.
  for (const row of bundle.tables.staff_users) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const existing = targetStaff.get(sourceId);
      const byEmail = (targetStaffByEmail.get(lower(row.email)) ?? []).filter((candidate) => lower(candidate.id) !== sourceId);
      if (existing) {
        if (byEmail.length > 0) {
          block("staff_email_conflict", "Email staf bentrok dengan akun target lain", {
            table: "staff_users",
            key: "email",
            sourceId,
            targetId: lower(byEmail[0]!.id),
          });
        }
      } else if (byEmail.length > 1) {
        block("natural_key_ambiguous", "Email staf cocok dengan lebih dari satu akun target", {
          table: "staff_users",
          key: "email",
          sourceId,
        });
      } else if (byEmail.length === 1) {
        mapped = lower(byEmail[0]!.id);
        relink("staff_users", sourceId, mapped, "email", "Email staf cocok; akun target diarahkan ulang");
      }
    }
    idMaps.staff_users.set(sourceId, mapped);
  }

  for (const row of bundle.tables.member_users) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const email = lower(row.email);
      const ref = str(row.member_ref);
      const referral = row.referral_code ? str(row.referral_code) : "";
      const candidates = new Map<string, Row>();
      for (const rowMatch of [
        ...(targetMembersByEmail.get(email) ?? []),
        ...(ref ? targetMembersByRef.get(ref) ?? [] : []),
        ...(referral ? targetMembersByReferral.get(referral) ?? [] : []),
      ]) {
        const id = lower(rowMatch.id);
        if (id !== sourceId) candidates.set(id, rowMatch);
      }
      const existing = targetMembers.get(sourceId);
      if (existing) {
        if (candidates.size > 0) {
          block("member_natural_key_conflict", "Identitas member bentrok dengan member target lain", {
            table: "member_users",
            key: "email/member_ref/referral_code",
            sourceId,
            targetId: [...candidates.keys()][0]!,
          });
        }
      } else if (candidates.size > 1) {
        block("natural_key_ambiguous", "Member cocok dengan lebih dari satu akun target", {
          table: "member_users",
          key: "email/member_ref/referral_code",
          sourceId,
        });
      } else if (candidates.size === 1) {
        mapped = [...candidates.keys()][0]!;
        relink("member_users", sourceId, mapped, "email/member_ref/referral_code", "Member cocok; akun target diarahkan ulang");
      }
    }
    idMaps.member_users.set(sourceId, mapped);
  }
  const mappedMemberOwners = new Map<string, string>();
  for (const row of bundle.tables.member_users) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    const mapped = idMaps.member_users.get(sourceId) ?? sourceId;
    if (mappedMemberOwners.has(mapped) && mappedMemberOwners.get(mapped) !== sourceId) {
      block("member_mapping_collision", "Dua member bundle dipetakan ke member target yang sama", {
        table: "member_users",
        sourceId,
        targetId: mapped,
      });
    }
    mappedMemberOwners.set(mapped, sourceId);
  }

  for (const row of bundle.tables.member_wallets) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const mappedMember = lower(mapId("member_users", row.member_id));
      const targetMember = target.members.find((member) => lower(member.id) === mappedMember);
      const targetWalletId = normalizeUuid(targetMember?.wallet?.id);
      if (targetWalletId) {
        mapped = targetWalletId;
        if (mapped !== sourceId) relink("member_wallets", sourceId, mapped, "member_id", "Wallet member digabung ke wallet target");
      } else if (targetMembers.get(sourceId) && lower((targetMembers.get(sourceId) as Row).memberId) !== mappedMember) {
        block("wallet_member_conflict", "Wallet target dengan id sama terhubung ke member berbeda", {
          table: "member_wallets",
          sourceId,
        });
      }
    }
    idMaps.member_wallets.set(sourceId, mapped);
  }

  for (const row of bundle.tables.member_api_keys) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const keyHash = lower(row.key_hash);
      const prefix = str(row.prefix);
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidates = target.members
        .flatMap((member) => member.apiKeys ?? [])
        .filter((candidate) => {
          const id = lower(candidate.id);
          return id !== sourceId && (lower(candidate.key_hash) === keyHash || str(candidate.prefix) === prefix);
        });
      const existing = target.members.flatMap((m) => m.apiKeys ?? []).find((k) => lower(k.id) === sourceId);
      if (existing) {
        if (candidates.length > 0) {
          block("api_key_conflict", "API key bentrok dengan key target lain", {
            table: "member_api_keys",
            key: "prefix/key_hash",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        }
      } else if (candidates.length > 1) {
        block("natural_key_ambiguous", "API key cocok dengan lebih dari satu key target", {
          table: "member_api_keys",
          key: "prefix/key_hash",
          sourceId,
        });
      } else if (candidates.length === 1) {
        const candidate = candidates[0]!;
        const ownerMember = target.members.find((member) =>
          (member.apiKeys ?? []).some((keyRow) => lower(keyRow.id) === lower(candidate.id)),
        );
        if (
          lower(candidate.key_hash) !== keyHash ||
          str(candidate.prefix) !== prefix ||
          lower(ownerMember?.id) !== mappedMember
        ) {
          block("api_key_conflict", "Prefix API key bentrok dengan konfigurasi key target berbeda", {
            table: "member_api_keys",
            key: "prefix/key_hash",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("member_api_keys", sourceId, mapped, "prefix/key_hash", "API key cocok; key target diarahkan ulang");
        }
      }
    }
    idMaps.member_api_keys.set(sourceId, mapped);
  }

  for (const row of bundle.tables.model_aliases) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const alias = lower(row.alias);
      const candidates = target.aliases.filter((item) => lower(item.alias) === alias && lower(item.id) !== sourceId);
      const existing = targetAliases.get(sourceId);
      if (candidates.length > 0) {
        const candidate = candidates[0]!;
        if (existing) {
          block("alias_conflict", "Alias bentrok dengan alias target lain", {
            table: "model_aliases",
            key: "alias",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else if (str(candidate.targetPublicModelId) !== str(row.target_public_model_id)) {
          block("alias_target_conflict", "Alias sama dengan target model berbeda di panel tujuan", {
            table: "model_aliases",
            key: "alias",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("model_aliases", sourceId, mapped, "alias", "Alias cocok dengan target model sama; diarahkan ulang");
        }
      }
    }
    idMaps.model_aliases.set(sourceId, mapped);
  }

  for (const row of bundle.tables.model_sell_prices) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.sellPrices.filter(
        (item) => str(item.modelPublicId) === str(row.model_public_id) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetSellPrices.get(sourceId)) {
          block("sell_price_conflict", "Harga jual model bentrok dengan baris target lain", {
            table: "model_sell_prices",
            key: "model_public_id",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("model_sell_prices", sourceId, mapped, "model_public_id", "Harga jual model cocok; diarahkan ulang");
        }
      }
    }
    idMaps.model_sell_prices.set(sourceId, mapped);
  }

  for (const row of bundle.tables.plans) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.plans.filter((item) => str(item.code) === str(row.code) && lower(item.id) !== sourceId);
      if (candidates.length > 0) {
        if (targetPlans.get(sourceId)) {
          block("plan_code_conflict", "Kode plan bentrok dengan plan target lain", {
            table: "plans",
            key: "code",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("plans", sourceId, mapped, "code", "Kode plan cocok; plan target diarahkan ulang");
        }
      }
    }
    idMaps.plans.set(sourceId, mapped);
  }

  for (const row of bundle.tables.plan_purchases) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge" && row.idempotency_key) {
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidates = target.purchases.filter(
        (item) =>
          lower(item.memberId) === mappedMember &&
          str(item.idempotencyKey) === str(row.idempotency_key) &&
          lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        const candidate = candidates[0]!;
        if (targetPurchases.get(sourceId)) {
          block("plan_purchase_conflict", "Pembelian plan bentrok dengan baris target lain", {
            table: "plan_purchases",
            key: "member_idempotency",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else if (
          lower(candidate.planId) !== lower(mapId("plans", row.plan_id)) ||
          str(candidate.priceIdrMikroSen) !== str(row.price_idr_mikro_sen)
        ) {
          block("plan_purchase_conflict", "Pembelian plan dengan idempotency sama memiliki konfigurasi berbeda", {
            table: "plan_purchases",
            key: "member_idempotency",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("plan_purchases", sourceId, mapped, "member_idempotency", "Pembelian plan cocok; diarahkan ulang");
        }
      }
    }
    idMaps.plan_purchases.set(sourceId, mapped);
  }

  for (const row of bundle.tables.member_entitlements) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidates = target.entitlements.filter(
        (item) => lower(item.memberId) === mappedMember && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetEntitlements.get(sourceId)) {
          block("entitlement_conflict", "Entitlement member bentrok dengan baris target lain", {
            table: "member_entitlements",
            key: "member_id",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("member_entitlements", sourceId, mapped, "member_id", "Entitlement member cocok; diarahkan ulang");
        }
      }
    }
    idMaps.member_entitlements.set(sourceId, mapped);
  }

  for (const row of bundle.tables.vouchers) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const codeHash = lower(row.code_hash);
      const candidates = target.vouchers.filter((item) => lower(item.codeHash) === codeHash && lower(item.id) !== sourceId);
      if (candidates.length > 0) {
        const candidate = candidates[0]!;
        const sameConfig =
          str(candidate.type) === str(row.type) &&
          str(candidate.amount) === str(row.amount) &&
          str(candidate.bonusAmount) === str(row.bonus_amount) &&
          String(candidate.maxRedemptions ?? "") === String(row.max_redemptions ?? "") &&
          String(candidate.perMemberLimit ?? "") === String(row.per_member_limit ?? "") &&
          (iso(candidate.expiresAt) ?? "") === (iso(row.expires_at) ?? "");
        if (targetVouchers.get(sourceId)) {
          block("voucher_conflict", "Voucher bentrok dengan voucher target lain", {
            table: "vouchers",
            key: "code_hash",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else if (!sameConfig) {
          block("voucher_config_conflict", "Voucher dengan kode sama memiliki konfigurasi berbeda di panel tujuan", {
            table: "vouchers",
            key: "code_hash",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("vouchers", sourceId, mapped, "code_hash", "Voucher cocok; voucher target diarahkan ulang");
        }
      }
    }
    idMaps.vouchers.set(sourceId, mapped);
  }

  for (const row of bundle.tables.voucher_redemptions) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge" && row.idempotency_key) {
      const mappedVoucher = lower(mapId("vouchers", row.voucher_id));
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidates = target.redemptions.filter(
        (item) =>
          lower(item.voucherId) === mappedVoucher &&
          lower(item.memberId) === mappedMember &&
          str(item.idempotencyKey) === str(row.idempotency_key) &&
          lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetRedemptions.get(sourceId)) {
          block("voucher_redemption_conflict", "Penukaran voucher bentrok dengan baris target lain", {
            table: "voucher_redemptions",
            key: "voucher_member_idempotency",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("voucher_redemptions", sourceId, mapped, "voucher_member_idempotency", "Penukaran voucher cocok; diarahkan ulang");
        }
      }
    }
    idMaps.voucher_redemptions.set(sourceId, mapped);
  }

  for (const row of bundle.tables.referral_rewards) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge" && str(row.trigger_type) === "first_topup") {
      const mappedReferee = lower(mapId("member_users", row.referee_member_id));
      const mappedReferrer = lower(mapId("member_users", row.referrer_member_id));
      const candidates = target.referralRewards.filter(
        (item) =>
          lower(item.refereeMemberId) === mappedReferee &&
          str(item.triggerType) === "first_topup" &&
          lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        const candidate = candidates[0]!;
        if (targetRewards.get(sourceId)) {
          block("referral_reward_conflict", "Reward referral bentrok dengan baris target lain", {
            table: "referral_rewards",
            key: "referee_first_topup",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else if (
          lower(candidate.referrerMemberId) !== mappedReferrer ||
          str(candidate.amount) !== str(row.amount)
        ) {
          block("referral_reward_conflict", "Reward referral first_topup memiliki konfigurasi berbeda", {
            table: "referral_rewards",
            key: "referee_first_topup",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("referral_rewards", sourceId, mapped, "referee_first_topup", "Reward referral cocok; diarahkan ulang");
        }
      }
    }
    idMaps.referral_rewards.set(sourceId, mapped);
  }

  for (const row of bundle.tables.announcements) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.announcements.filter(
        (item) => str(item.slug) === str(row.slug) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetAnnouncements.get(sourceId)) {
          block("announcement_slug_conflict", "Slug pengumuman bentrok dengan baris target lain", {
            table: "announcements",
            key: "slug",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("announcements", sourceId, mapped, "slug", "Slug pengumuman cocok; diarahkan ulang");
        }
      }
    }
    idMaps.announcements.set(sourceId, mapped);
  }

  for (const row of bundle.tables.announcement_dismissals) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const mappedAnnouncement = lower(mapId("announcements", row.announcement_id));
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidate = target.dismissals.find(
        (item) =>
          lower(item.announcementId) === mappedAnnouncement &&
          lower(item.memberId) === mappedMember &&
          lower(item.id) !== sourceId,
      );
      if (candidate) {
        mapped = lower(candidate.id);
        relink("announcement_dismissals", sourceId, mapped, "announcement_member", "Dismissal pengumuman cocok; diarahkan ulang");
      }
    }
    idMaps.announcement_dismissals.set(sourceId, mapped);
  }

  for (const row of bundle.tables.assets) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const digest = lower(row.sha256);
      const candidate = target.assetRows.find((item) => lower(item.sha256) === digest && lower(item.id) !== sourceId);
      if (candidate) {
        mapped = lower(candidate.id);
        relink("assets", sourceId, mapped, "sha256", "Aset dengan checksum sama cocok; diarahkan ulang");
      }
    }
    idMaps.assets.set(sourceId, mapped);
  }

  for (const row of bundle.tables.tenant_domains) {
    if (isPlatformSubdomain(row)) continue;
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.domains.filter(
        (item) => lower(item.hostname) === lower(row.hostname) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetDomains.get(sourceId)) {
          block("domain_conflict", "Hostname domain bentrok dengan baris target lain", {
            table: "tenant_domains",
            key: "hostname",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("tenant_domains", sourceId, mapped, "hostname", "Hostname domain cocok; domain target diarahkan ulang");
        }
      }
    }
    idMaps.tenant_domains.set(sourceId, mapped);
  }

  for (const row of bundle.tables.webhook_endpoints) {
    const sourceId = normalizeUuid(row.id);
    if (sourceId) idMaps.webhook_endpoints.set(sourceId, sourceId);
  }

  for (const row of bundle.tables.webhook_deliveries) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const mappedEndpoint = lower(mapId("webhook_endpoints", row.endpoint_id));
      const candidate = target.webhookDeliveries.find(
        (item) =>
          lower(item.endpointId) === mappedEndpoint &&
          str(item.idempotencyKey) === str(row.idempotency_key) &&
          lower(item.id) !== sourceId,
      );
      if (candidate) {
        mapped = lower(candidate.id);
        relink("webhook_deliveries", sourceId, mapped, "endpoint_idempotency", "Delivery webhook cocok; diarahkan ulang");
      }
    }
    idMaps.webhook_deliveries.set(sourceId, mapped);
  }

  for (const row of bundle.tables.inbound_payment_webhooks) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidate = target.inboundWebhooks.find(
        (item) =>
          str(item.gateway) === str(row.gateway) &&
          str(item.eventId) === str(row.event_id) &&
          lower(item.id) !== sourceId,
      );
      if (candidate) {
        mapped = lower(candidate.id);
        relink("inbound_payment_webhooks", sourceId, mapped, "gateway_event_id", "Webhook pembayaran masuk cocok; diarahkan ulang");
      }
    }
    idMaps.inbound_payment_webhooks.set(sourceId, mapped);
  }

  for (const row of bundle.tables.tenant_payment_gateways) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.paymentGateways.filter(
        (item) => str(item.provider) === str(row.provider) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetGateways.get(sourceId)) {
          block("payment_gateway_conflict", "Provider payment gateway bentrok dengan baris target lain", {
            table: "tenant_payment_gateways",
            key: "provider",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("tenant_payment_gateways", sourceId, mapped, "provider", "Payment gateway cocok; diarahkan ulang");
        }
      }
      const tokenOwner = target.paymentGateways.find(
        (item) => str(item.webhookToken) === str(row.webhook_token) && lower(item.id) !== mapped,
      );
      if (tokenOwner) {
        block("payment_gateway_token_conflict", "Token webhook payment gateway bentrok dengan provider lain", {
          table: "tenant_payment_gateways",
          key: "webhook_token",
          sourceId,
          targetId: lower(tokenOwner.id),
        });
      }
    }
    idMaps.tenant_payment_gateways.set(sourceId, mapped);
  }

  for (const row of bundle.tables.payment_transactions) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const mappedMember = lower(mapId("member_users", row.member_id));
      const candidates = target.paymentTransactions.filter(
        (item) => str(item.orderId) === str(row.order_id) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        const candidate = candidates[0]!;
        if (targetPayments.get(sourceId)) {
          block("payment_order_conflict", "Order pembayaran bentrok dengan baris target lain", {
            table: "payment_transactions",
            key: "order_id",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else if (
          lower(candidate.memberId) !== mappedMember ||
          str(candidate.amountMikroSen) !== str(row.amount_mikro_sen)
        ) {
          block("payment_order_conflict", "Order pembayaran sama memiliki member/jumlah berbeda", {
            table: "payment_transactions",
            key: "order_id",
            sourceId,
            targetId: lower(candidate.id),
          });
        } else {
          mapped = lower(candidate.id);
          relink("payment_transactions", sourceId, mapped, "order_id", "Order pembayaran cocok; diarahkan ulang");
        }
      }
      if (row.idempotency_key) {
        const idemOwner = target.paymentTransactions.find(
          (item) =>
            lower(item.memberId) === mappedMember &&
            str(item.idempotencyKey) === str(row.idempotency_key) &&
            lower(item.id) !== mapped,
        );
        if (idemOwner) {
          block("payment_idempotency_conflict", "Idempotency transaksi pembayaran bentrok dengan baris target", {
            table: "payment_transactions",
            key: "member_idempotency",
            sourceId,
            targetId: lower(idemOwner.id),
          });
        }
      }
    }
    idMaps.payment_transactions.set(sourceId, mapped);
  }

  for (const row of bundle.tables.reseller_credentials) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidates = target.credentials.filter(
        (item) => str(item.kind) === str(row.kind) && lower(item.id) !== sourceId,
      );
      if (candidates.length > 0) {
        if (targetCredentials.get(sourceId)) {
          block("credential_kind_conflict", "Jenis kredensial bentrok dengan baris target lain", {
            table: "reseller_credentials",
            key: "kind",
            sourceId,
            targetId: lower(candidates[0]!.id),
          });
        } else {
          mapped = lower(candidates[0]!.id);
          relink("reseller_credentials", sourceId, mapped, "kind", "Kredensial pusat cocok; diarahkan ulang");
        }
      }
    }
    idMaps.reseller_credentials.set(sourceId, mapped);
  }

  for (const row of bundle.tables.request_logs) {
    const sourceId = normalizeUuid(row.id);
    if (!sourceId) continue;
    let mapped = sourceId;
    if (mode === "merge") {
      const candidate = target.requestLogs.find(
        (item) => str(item.requestId) === str(row.request_id) && lower(item.id) !== sourceId,
      );
      if (candidate) {
        mapped = lower(candidate.id);
        relink("request_logs", sourceId, mapped, "request_id", "Request log cocok; diarahkan ulang");
      }
    }
    idMaps.request_logs.set(sourceId, mapped);
  }

  const identityTables: MigrationEntityTable[] = [
    "referral_rules",
    "notifications",
    "audit_logs",
  ];
  for (const table of identityTables) {
    for (const row of bundle.tables[table]) {
      const sourceId = normalizeUuid(row.id);
      if (sourceId) idMaps[table].set(sourceId, sourceId);
    }
  }

  const transformRow = (table: MigrationEntityTable, source: Row): Row => {
    const row: Row = { ...toRow(source) };
    const map = (field: string, parent: MigrationEntityTable) => {
      if (row[field] === null || row[field] === undefined) return;
      row[field] = mapId(parent, row[field]);
    };
    const sourceId = normalizeUuid(source.id);
    if (sourceId && row.id !== undefined) row.id = idMaps[table].get(sourceId) ?? sourceId;
    switch (table) {
      case "staff_users":
        // email is a natural key, not an ID reference
        break;
      case "member_users":
        map("referredByMemberId", "member_users");
        break;
      case "member_wallets":
        map("memberId", "member_users");
        break;
      case "member_ledger_transactions":
        map("memberId", "member_users");
        break;
      case "member_api_keys":
        map("memberId", "member_users");
        if (Array.isArray(row.allowedModelIds)) {
          row.allowedModelIds = row.allowedModelIds.map((item) => {
            const id = normalizeUuid(item);
            if (!id) return item;
            return idMaps.model_aliases.get(id) ?? item;
          });
        }
        break;
      case "model_sell_prices":
        map("updatedBy", "staff_users");
        break;
      case "plans":
        map("createdBy", "staff_users");
        if (Array.isArray(row.allowedModelIds)) {
          row.allowedModelIds = row.allowedModelIds.map((item) => {
            const id = normalizeUuid(item);
            if (!id) return item;
            return idMaps.model_aliases.get(id) ?? item;
          });
        }
        break;
      case "plan_purchases":
        map("planId", "plans");
        map("memberId", "member_users");
        break;
      case "member_entitlements":
        map("memberId", "member_users");
        map("planId", "plans");
        if (Array.isArray(row.allowedModelIds)) {
          row.allowedModelIds = row.allowedModelIds.map((item) => {
            const id = normalizeUuid(item);
            if (!id) return item;
            return idMaps.model_aliases.get(id) ?? item;
          });
        }
        break;
      case "vouchers":
        map("createdBy", "staff_users");
        break;
      case "voucher_redemptions":
        map("voucherId", "vouchers");
        map("memberId", "member_users");
        break;
      case "referral_rules":
        map("updatedBy", "staff_users");
        break;
      case "referral_rewards":
        map("referrerMemberId", "member_users");
        map("refereeMemberId", "member_users");
        break;
      case "announcements":
        map("createdBy", "staff_users");
        break;
      case "announcement_dismissals":
        map("announcementId", "announcements");
        map("memberId", "member_users");
        break;
      case "assets":
        map("uploadedBy", "staff_users");
        break;
      case "tenant_domains":
        break;
      case "webhook_endpoints":
        map("createdBy", "staff_users");
        break;
      case "webhook_deliveries":
        map("endpointId", "webhook_endpoints");
        break;
      case "tenant_payment_gateways":
        map("createdBy", "staff_users");
        break;
      case "payment_transactions":
        map("memberId", "member_users");
        break;
      case "tenant_email_settings":
        map("updatedBy", "staff_users");
        break;
      case "reseller_credentials":
        map("createdBy", "staff_users");
        break;
      case "notifications":
        map("memberId", "member_users");
        break;
      case "request_logs":
        map("memberId", "member_users");
        map("memberKeyId", "member_api_keys");
        break;
      case "audit_logs": {
        const actorType = str(source.actor_type);
        if (actorType === "staff") map("actorId", "staff_users");
        else if (actorType === "member") map("actorId", "member_users");
        const targetType = str(source.target_type);
        if (targetType === "member") map("targetId", "member_users");
        else if (targetType === "staff") map("targetId", "staff_users");
        break;
      }
      default:
        break;
    }
    return row;
  };

  // Wallet + ledger reconciliation and merge/replace semantics.
  const walletRowsByMember = new Map<string, Row>();
  const ledgerRowsByMember = new Map<string, Row[]>();
  const membersReconciliation: MemberReconciliation[] = [];
  const existingMembersById = new Map(target.members.map((member) => [lower(member.id), member]));

  for (const walletSource of bundle.tables.member_wallets) {
    const walletSourceId = normalizeUuid(walletSource.id);
    if (!walletSourceId) continue;
    const sourceMemberId = lower(walletSource.member_id);
    const mappedMemberId = lower(idMaps.member_users.get(sourceMemberId) ?? sourceMemberId);
    const mappedWalletId = idMaps.member_wallets.get(walletSourceId) ?? walletSourceId;
    const memberSource = bundle.tables.member_users.find((row) => lower(row.id) === sourceMemberId);
    const sourceLedger = bundle.tables.member_ledger_transactions.filter(
      (row) => lower(row.member_id) === sourceMemberId,
    );
    const incomingAvailable = big(walletSource.available_balance) ?? 0n;
    const incomingReserved = big(walletSource.reserved_balance) ?? 0n;
    const incomingVersion = big(walletSource.version) ?? 0n;
    let finalAvailable = incomingAvailable;
    let finalReserved = incomingReserved;
    let finalVersion = incomingVersion;
    let existingAvailable = 0n;
    let existingReserved = 0n;
    let existingLedgerCount = 0;
    let ledgerAdded = 0;
    let ledgerSkipped = 0;
    let memberOk = true;
    const targetMember = mode === "merge" ? existingMembersById.get(mappedMemberId) : undefined;
    const targetLedger = targetMember?.ledger ?? [];
    const targetWallet = targetMember?.wallet ?? null;

    if (mode === "replace") {
      const running = { available: 0n, reserved: 0n, version: 0n };
      for (const ledgerSource of sourceLedger) {
        const ledgerSourceId = normalizeUuid(ledgerSource.id);
        if (!ledgerSourceId) continue;
        const amount = big(ledgerSource.amount);
        const reservedDelta = big(ledgerSource.reserved_delta);
        if (amount === null || reservedDelta === null) {
          block("ledger_value_invalid", "Nilai ledger tidak valid", {
            table: "member_ledger_transactions",
            sourceId: ledgerSourceId,
          });
          memberOk = false;
          continue;
        }
        running.available += amount;
        running.reserved += reservedDelta;
        running.version += 1n;
        if (running.available < 0n || running.reserved < 0n) {
          block("negative_balance", "Saldo member menjadi negatif", {
            table: "member_ledger_transactions",
            sourceId: ledgerSourceId,
          });
          memberOk = false;
        }
        const transformed = transformRow("member_ledger_transactions", ledgerSource);
        transformed.id = ledgerSourceId;
        transformed.memberId = mappedMemberId;
        transformed.balanceAfter = running.available.toString();
        transformed.reservedAfter = running.reserved.toString();
        transformed.walletVersion = running.version.toString();
        idMaps.member_ledger_transactions.set(ledgerSourceId, ledgerSourceId);
        ledgerRowsByMember.set(mappedMemberId, [...(ledgerRowsByMember.get(mappedMemberId) ?? []), transformed]);
        ledgerAdded += 1;
      }
      if (
        running.available !== finalAvailable ||
        running.reserved !== finalReserved ||
        running.version !== finalVersion
      ) {
        block("balance_ledger_mismatch", "Saldo wallet tidak sama dengan penjumlahan ledger", {
          table: "member_wallets",
          sourceId: walletSourceId,
        });
        memberOk = false;
      }
      finalAvailable = running.available;
      finalReserved = running.reserved;
      finalVersion = running.version;
    } else {
      let targetSumAvailable = 0n;
      let targetSumReserved = 0n;
      for (const row of targetLedger) {
        targetSumAvailable += big(row.amount) ?? 0n;
        targetSumReserved += big(row.reservedDelta) ?? 0n;
      }
      existingLedgerCount = targetLedger.length;
      if (targetWallet) {
        existingAvailable = big(targetWallet.availableBalance) ?? 0n;
        existingReserved = big(targetWallet.reservedBalance) ?? 0n;
        const targetVersion = big(targetWallet.version) ?? 0n;
        if (
          existingAvailable !== targetSumAvailable ||
          existingReserved !== targetSumReserved ||
          targetVersion !== BigInt(targetLedger.length)
        ) {
          block("target_ledger_inconsistent", "Wallet target yang sudah ada tidak cocok dengan ledger target", {
            table: "member_wallets",
            sourceId: walletSourceId,
            ...(targetMember ? { targetId: lower(targetMember.id) } : {}),
          });
          memberOk = false;
        }
      } else if (targetLedger.length > 0) {
        block("target_wallet_missing", "Ledger target ditemukan tanpa wallet target", {
          table: "member_wallets",
          sourceId: walletSourceId,
        });
        memberOk = false;
      }
      let runningAvailable = existingAvailable;
      let runningReserved = existingReserved;
      let runningVersion = BigInt(targetLedger.length);
      const existingIds = new Set(targetLedger.map((row) => lower(row.id)));
      const existingIdempotency = new Map<string, Row>();
      for (const row of targetLedger) {
        if (typeof row.idempotencyKey === "string" && row.idempotencyKey) {
          existingIdempotency.set(row.idempotencyKey, row);
        }
      }
      const appended: Row[] = [];
      for (const ledgerSource of sourceLedger) {
        const ledgerSourceId = normalizeUuid(ledgerSource.id);
        if (!ledgerSourceId) continue;
        const amount = big(ledgerSource.amount);
        const reservedDelta = big(ledgerSource.reserved_delta);
        if (amount === null || reservedDelta === null) {
          block("ledger_value_invalid", "Nilai ledger tidak valid", {
            table: "member_ledger_transactions",
            sourceId: ledgerSourceId,
          });
          memberOk = false;
          continue;
        }
        if (existingIds.has(ledgerSourceId)) {
          idMaps.member_ledger_transactions.set(ledgerSourceId, ledgerSourceId);
          ledgerSkipped += 1;
          continue;
        }
        const idem = typeof ledgerSource.idempotency_key === "string" ? ledgerSource.idempotency_key : null;
        if (idem && existingIdempotency.has(idem)) {
          const existingRow = existingIdempotency.get(idem)!;
          if (
            lower(existingRow.memberId) !== mappedMemberId ||
            str(existingRow.type) !== str(ledgerSource.type) ||
            str(existingRow.amount) !== str(ledgerSource.amount) ||
            str(existingRow.reservedDelta) !== str(ledgerSource.reserved_delta)
          ) {
            block("ledger_idempotency_conflict", "Idempotency ledger bentrok dengan transaksi target berbeda", {
              table: "member_ledger_transactions",
              sourceId: ledgerSourceId,
              targetId: lower(existingRow.id),
            });
            memberOk = false;
          } else {
            idMaps.member_ledger_transactions.set(ledgerSourceId, lower(existingRow.id));
            ledgerSkipped += 1;
          }
          continue;
        }
        runningAvailable += amount;
        runningReserved += reservedDelta;
        runningVersion += 1n;
        if (runningAvailable < 0n || runningReserved < 0n) {
          block("negative_balance", "Saldo member menjadi negatif setelah penggabungan", {
            table: "member_ledger_transactions",
            sourceId: ledgerSourceId,
          });
          memberOk = false;
        }
        const transformed = transformRow("member_ledger_transactions", ledgerSource);
        transformed.id = ledgerSourceId;
        transformed.memberId = mappedMemberId;
        transformed.balanceAfter = runningAvailable.toString();
        transformed.reservedAfter = runningReserved.toString();
        transformed.walletVersion = runningVersion.toString();
        idMaps.member_ledger_transactions.set(ledgerSourceId, ledgerSourceId);
        existingIds.add(ledgerSourceId);
        if (idem) existingIdempotency.set(idem, { ...ledgerSource, id: ledgerSourceId, member_id: mappedMemberId });
        appended.push(transformed);
        ledgerAdded += 1;
      }
      finalAvailable = runningAvailable;
      finalReserved = runningReserved;
      finalVersion = runningVersion;
      ledgerRowsByMember.set(mappedMemberId, [...targetLedger, ...appended]);
    }
    if (mode === "replace") {
      // ledgerRowsByMember already populated above.
    }
    if (finalVersion !== BigInt(existingLedgerCount) + BigInt(ledgerAdded) || finalAvailable < 0n || finalReserved < 0n) {
      block("balance_ledger_mismatch", "Rekonsiliasi saldo wallet dan ledger gagal", {
        table: "member_wallets",
        sourceId: walletSourceId,
      });
      memberOk = false;
    }
    const walletRow = transformRow("member_wallets", walletSource);
    walletRow.id = mappedWalletId;
    walletRow.memberId = mappedMemberId;
    walletRow.availableBalance = finalAvailable.toString();
    walletRow.reservedBalance = finalReserved.toString();
    walletRow.version = finalVersion.toString();
    if (mode === "merge" && targetMember?.wallet) {
      walletRow.createdAt = targetMember.wallet.createdAt ?? walletRow.createdAt ?? null;
      walletRow.updatedAt = targetMember.wallet.updatedAt ?? walletRow.updatedAt ?? walletRow.createdAt ?? null;
    }
    walletRowsByMember.set(mappedMemberId, walletRow);
    membersReconciliation.push({
      memberId: mappedMemberId,
      memberRef: memberSource ? str(memberSource.member_ref) : null,
      emailMasked: memberSource ? maskedEmail(memberSource.email) : null,
      existingAvailable: existingAvailable.toString(),
      existingReserved: existingReserved.toString(),
      existingLedgerRows: existingLedgerCount,
      incomingAvailable: incomingAvailable.toString(),
      incomingReserved: incomingReserved.toString(),
      incomingLedgerRows: sourceLedger.length,
      finalAvailable: finalAvailable.toString(),
      finalReserved: finalReserved.toString(),
      finalLedgerRows: Number(finalVersion),
      ledgerRowsAdded: ledgerAdded,
      ledgerRowsSkipped: ledgerSkipped,
      status: memberOk ? "ok" : "failed",
    });
  }

  // Build the output state.
  const state: ExampleSchema = mode === "replace" ? emptyExampleSchema() : cloneState(target);
  state.panelLicense = target.panelLicense;
  state.appliedMigrationIds = [...target.appliedMigrationIds, bundle.manifest.migrationId];
  state.migrationId = bundle.manifest.migrationId;

  const upsert = (
    collection: Array<Record<string, unknown>>,
    row: Row,
    table: MigrationEntityTable,
  ) => {
    const id = normalizeUuid(row.id);
    if (!id) {
      collection.push(row);
      return;
    }
    const index = collection.findIndex((item) => lower(item.id) === id);
    if (index >= 0) collection[index] = row;
    else collection.push(row);
  };

  const singleton = (table: MigrationEntityTable) => {
    const row = bundle.tables[table][0];
    return row ? toRow(row) : null;
  };
  if (bundle.tables.tenant_settings.length > 0 || mode === "replace") state.tenant.settings = singleton("tenant_settings");
  if (bundle.tables.tenant_branding.length > 0 || mode === "replace") state.tenant.branding = singleton("tenant_branding");
  if (bundle.tables.tenant_email_settings.length > 0 || mode === "replace") {
    state.tenant.emailSettings = singleton("tenant_email_settings");
  }
  if (bundle.tables.referral_rules.length > 0 || mode === "replace") {
    state.tenant.referralRules = singleton("referral_rules");
  }

  const targetMemberMap = new Map(target.members.map((member) => [lower(member.id), member]));
  const transformedMembers: ExampleMember[] = [];
  for (const source of bundle.tables.member_users) {
    const id = normalizeUuid(source.id);
    if (!id) continue;
    const mappedId = idMaps.member_users.get(id) ?? id;
    const row = transformRow("member_users", source) as ExampleMember;
    row.id = mappedId;
    row.wallet = (walletRowsByMember.get(mappedId) as unknown as ExampleWallet | undefined) ?? null;
    row.ledger = ledgerRowsByMember.get(mappedId) ?? targetMemberMap.get(mappedId)?.ledger ?? [];
    row.apiKeys = [];
    const memberApiKeys = bundle.tables.member_api_keys
      .filter((keyRow) => lower(idMaps.member_users.get(lower(keyRow.member_id)) ?? keyRow.member_id) === mappedId)
      .map((keyRow) => transformRow("member_api_keys", keyRow));
    const existingMemberKeys = mode === "merge" ? targetMemberMap.get(mappedId)?.apiKeys ?? [] : [];
    const mergedKeys = [...existingMemberKeys];
    for (const keyRow of memberApiKeys) {
      const keyId = lower(keyRow.id);
      const index = mergedKeys.findIndex((item) => lower(item.id) === keyId);
      if (index >= 0) mergedKeys[index] = keyRow;
      else mergedKeys.push(keyRow);
    }
    row.apiKeys = mergedKeys;
    transformedMembers.push(row);
  }
  if (mode === "merge") {
    for (const existing of state.members) {
      if (!transformedMembers.some((member) => lower(member.id) === lower(existing.id))) {
        transformedMembers.push(existing);
      }
    }
  }
  state.members = transformedMembers;

  const applyCollection = (
    table: MigrationEntityTable,
    collection: Array<Record<string, unknown>>,
    skip?: (row: Row) => boolean,
  ) => {
    if (mode === "replace") collection.length = 0;
    for (const source of bundle.tables[table]) {
      if (skip?.(source)) continue;
      upsert(collection, transformRow(table, source), table);
    }
  };
  applyCollection("staff_users", state.staff);
  // Remove target bootstrap owners not present in the bundle during merge.
  if (mode === "merge") {
    const bundleStaffIds = new Set(
      bundle.tables.staff_users
        .map((row) => normalizeUuid(row.id))
        .filter((id): id is string => id !== null)
        .map((id) => idMaps.staff_users.get(id) ?? id),
    );
    const bundleStaffEmails = new Set(bundle.tables.staff_users.map((row) => lower(row.email)));
    state.staff = state.staff.filter(
      (row) =>
        str(row.role) !== "owner" ||
        bundleStaffIds.has(lower(row.id)) ||
        bundleStaffEmails.has(lower(row.email)),
    );
  }
  applyCollection("model_aliases", state.aliases);
  applyCollection("model_sell_prices", state.sellPrices);
  applyCollection("plans", state.plans);
  applyCollection("plan_purchases", state.purchases);
  applyCollection("member_entitlements", state.entitlements);
  applyCollection("vouchers", state.vouchers);
  applyCollection("voucher_redemptions", state.redemptions);
  applyCollection("referral_rewards", state.referralRewards);
  applyCollection("announcements", state.announcements);
  applyCollection("announcement_dismissals", state.dismissals);
  applyCollection("assets", state.assetRows);
  applyCollection("tenant_domains", state.domains, (row) => isPlatformSubdomain(row));
  applyCollection("webhook_endpoints", state.webhookEndpoints);
  applyCollection("webhook_deliveries", state.webhookDeliveries);
  applyCollection("inbound_payment_webhooks", state.inboundWebhooks);
  applyCollection("tenant_payment_gateways", state.paymentGateways);
  applyCollection("payment_transactions", state.paymentTransactions);
  applyCollection("reseller_credentials", state.credentials);
  applyCollection("notifications", state.notifications);
  applyCollection("request_logs", state.requestLogs);
  applyCollection("audit_logs", state.auditLogs);

  if (mode === "replace") state.assets = [];
  else state.assets = state.assets.filter((asset) => lower(asset.id) !== "");
  for (const manifestAsset of bundle.manifest.assets) {
    const sourceRow = bundle.tables.assets.find((row) => lower(row.id) === lower(manifestAsset.id));
    if (!sourceRow) continue;
    const mappedId = idMaps.assets.get(lower(manifestAsset.id)) ?? lower(manifestAsset.id);
    const bytes = bundle.assets.get(manifestAsset.id);
    if (!bytes) continue;
    const asset: ExampleAsset = {
      id: mappedId,
      kind: manifestAsset.kind,
      mime: manifestAsset.mime,
      sha256: manifestAsset.sha256,
      byteSize: manifestAsset.byteSize,
      contentBase64: bytes.toString("base64"),
    };
    const index = state.assets.findIndex((item) => lower(item.id) === mappedId);
    if (index >= 0) state.assets[index] = asset;
    else state.assets.push(asset);
  }

  const blocking = conflicts.filter((conflict) => conflict.severity === "blocking");
  const warnings = conflicts.filter((conflict) => conflict.severity === "warning");
  const hasBlocking = blocking.length > 0;
  const rowCounts: Record<string, number> = {};
  for (const table of MIGRATION_ENTITY_TABLES) rowCounts[table] = bundle.tables[table].length;
  const checks: ImportCheck[] = [
    {
      id: "bundle_integrity",
      label: "Checksum, format, dan versi bundle",
      status: "pass",
      message: "Bundle terdekripsi, checksum dan format menvora-migration-bundle/1 valid",
    },
    {
      id: "row_counts",
      label: "Jumlah baris per tabel",
      status: conflicts.some((conflict) => conflict.code === "row_count_mismatch") ? "fail" : "pass",
      message: "Jumlah baris diperiksa terhadap manifest",
    },
    {
      id: "foreign_keys",
      label: "Referensi foreign key",
      status: conflicts.some((conflict) => conflict.code === "foreign_key_missing") ? "fail" : "pass",
      message: "Referensi foreign key diperiksa",
    },
    {
      id: "asset_checksums",
      label: "Checksum aset",
      status: conflicts.some((conflict) => conflict.code.startsWith("asset_")) ? "fail" : "pass",
      message: "Checksum dan ukuran aset diperiksa",
    },
    {
      id: "secret_reencryption",
      label: "Kompatibilitas re-enkripsi secret",
      status: secretCheck.conflicts.length > 0 ? "fail" : secretCheck.total > 0 ? "pass" : "warning",
      message:
        secretCheck.conflicts.length > 0
          ? "Ada secret yang tidak kompatibel untuk dienkripsi ulang"
          : `${secretCheck.total} secret ditandai untuk dienkripsi ulang; field _enc diteruskan`,
    },
    {
      id: "credential_hashes",
      label: "Kompatibilitas hash kredensial",
      status: conflicts.some((conflict) => conflict.code === "credential_hash_incompatible") ? "fail" : "pass",
      message: "Hash password dan API key diperiksa",
    },
    {
      id: "balance_ledger",
      label: "Rekonsiliasi saldo = penjumlahan ledger",
      status: membersReconciliation.every((item) => item.status === "ok") && !conflicts.some((c) => c.code === "balance_ledger_mismatch") ? "pass" : "fail",
      message: "Saldo wallet dan ledger member direkonsiliasi",
    },
    {
      id: "merge_conflicts",
      label: mode === "merge" ? "Konflik merge dan natural key" : "Aturan mode replace",
      status: hasBlocking ? "fail" : warnings.length > 0 ? "warning" : "pass",
      message:
        mode === "merge"
          ? hasBlocking
            ? "Dry-run gagal karena ada konflik tidak aman"
            : warnings.length > 0
              ? "Tidak ada konflik tidak aman; sebagian baris dicocokkan lewat natural key"
              : "Tidak ada konflik merge"
          : hasBlocking
            ? "Bundle memiliki masalah yang menghalangi replace"
            : "Replace akan mengganti seluruh data operasional dan mempertahankan lisensi panel target",
    },
    {
      id: "owner_presence",
      label: "Owner dan staff bundle",
      status: staffOwners.length > 0 ? "pass" : "fail",
      message: staffOwners.length > 0 ? "Bundle memiliki owner aktif" : "Bundle tidak memiliki owner aktif",
    },
  ];
  const ok = !hasBlocking && checks.every((check) => check.status !== "fail");
  const report: ImportReport = {
    ok,
    canCommit: ok,
    mode,
    migrationId: bundle.manifest.migrationId,
    formatVersion: bundle.manifest.formatVersion,
    checksum: bundle.manifest.checksum,
    rowCounts,
    storedCounts: storedCounts(state),
    checks,
    conflicts,
    membersReconciliation,
    assets: {
      count: bundle.manifest.assets.length,
      totalBytes: bundle.manifest.assets.reduce((sum, asset) => sum + asset.byteSize, 0),
      skippedPlatformDomains,
    },
    secrets: { reencrypted: secretCheck.reencrypted, passthrough: secretCheck.passthrough, total: secretCheck.total },
    replace: { requiresExtraConfirmation: mode === "replace", backupRetentionDays: 7 },
    alreadyImported: false,
    summary: ok
      ? `Dry-run ${mode} siap: ${MIGRATION_ENTITY_TABLES.length} tabel, ${bundle.manifest.assets.length} aset, ${membersReconciliation.length} member terekonsiliasi.`
      : `Dry-run ${mode} menemukan ${blocking.length} konflik yang harus diperbaiki.`,
  };
  state.lastReport = report;
  return { report, state, applied: ok };
}

function storedCounts(state: ExampleSchema): Record<string, number> {
  const counts: Record<string, number> = {};
  counts.tenant_settings = state.tenant.settings ? 1 : 0;
  counts.tenant_branding = state.tenant.branding ? 1 : 0;
  counts.staff_users = state.staff.length;
  counts.member_users = state.members.length;
  counts.member_wallets = state.members.filter((member) => member.wallet !== null).length;
  counts.member_ledger_transactions = state.members.reduce((sum, member) => sum + member.ledger.length, 0);
  counts.member_api_keys = state.members.reduce((sum, member) => sum + member.apiKeys.length, 0);
  counts.model_aliases = state.aliases.length;
  counts.model_sell_prices = state.sellPrices.length;
  counts.plans = state.plans.length;
  counts.plan_purchases = state.purchases.length;
  counts.member_entitlements = state.entitlements.length;
  counts.vouchers = state.vouchers.length;
  counts.voucher_redemptions = state.redemptions.length;
  counts.referral_rules = state.tenant.referralRules ? 1 : 0;
  counts.referral_rewards = state.referralRewards.length;
  counts.announcements = state.announcements.length;
  counts.announcement_dismissals = state.dismissals.length;
  counts.assets = state.assets.length;
  counts.tenant_domains = state.domains.length;
  counts.webhook_endpoints = state.webhookEndpoints.length;
  counts.webhook_deliveries = state.webhookDeliveries.length;
  counts.inbound_payment_webhooks = state.inboundWebhooks.length;
  counts.tenant_payment_gateways = state.paymentGateways.length;
  counts.payment_transactions = state.paymentTransactions.length;
  counts.tenant_email_settings = state.tenant.emailSettings ? 1 : 0;
  counts.reseller_credentials = state.credentials.length;
  counts.notifications = state.notifications.length;
  counts.request_logs = state.requestLogs.length;
  counts.audit_logs = state.auditLogs.length;
  return counts;
}

/** Dry-run only; returns the report without mutating or returning the target state. */
export function dryRunExampleImport(
  bundle: DecryptedBundle,
  targetInput: ExampleSchema | null | undefined,
  mode: ImportMode,
  options: ExampleImportOptions = {},
): ImportReport {
  return planExampleImport(bundle, targetInput, mode, options).report;
}

/** Applies merge/replace to a cloned example schema. Throws on blocking conflicts or missing replace confirmation. */
export function importIntoExampleSchema(
  bundle: DecryptedBundle,
  targetInput: ExampleSchema | null | undefined,
  mode: ImportMode,
  options: ExampleImportOptions = {},
): ExampleImportPlan {
  const plan = planExampleImport(bundle, targetInput, mode, options);
  if (plan.report.alreadyImported) return plan;
  if (!plan.report.ok) {
    const error = new Error(plan.report.summary) as Error & { code?: string; report?: ImportReport };
    error.code = "import_conflict";
    error.report = plan.report;
    throw error;
  }
  if (mode === "replace" && options.confirmReplace !== true && options.confirmation !== "REPLACE") {
    const error = new Error("Mode replace memerlukan konfirmasi tambahan") as Error & { code?: string; report?: ImportReport };
    error.code = "replace_confirmation_required";
    error.report = plan.report;
    throw error;
  }
  return plan;
}

export function exampleSchemaSummary(state: ExampleSchema): Record<string, unknown> {
  const stored = storedCounts(state);
  return {
    schemaVersion: state.schemaVersion,
    migrationId: state.migrationId,
    counts: stored,
    totalAvailable: state.members
      .reduce((sum, member) => sum + BigInt(member.wallet?.availableBalance ?? "0"), 0n)
      .toString(),
    totalReserved: state.members
      .reduce((sum, member) => sum + BigInt(member.wallet?.reservedBalance ?? "0"), 0n)
      .toString(),
    totalLedgerRows: state.members.reduce((sum, member) => sum + member.ledger.length, 0),
    assets: state.assets
      .map((asset) => ({
        id: asset.id,
        kind: asset.kind,
        mime: asset.mime,
        sha256: asset.sha256,
        byteSize: asset.byteSize,
        contentSha256: createHash("sha256").update(Buffer.from(asset.contentBase64, "base64")).digest("hex"),
      }))
      .sort((a, b) => a.sha256.localeCompare(b.sha256)),
    ownerEmail: [...state.staff].filter((row) => row.role === "owner").map((row) => row.email).sort()[0] ?? null,
    memberEmails: state.members.map((member) => member.email).sort(),
    platformSubdomains: state.domains.filter((row) => isPlatformSubdomain({
      kind: row.kind,
      hostname: row.hostname,
    })).length,
  };
}
