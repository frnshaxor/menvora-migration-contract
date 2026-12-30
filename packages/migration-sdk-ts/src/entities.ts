/**
 * Canonical entity list for `menvora-migration-bundle/1`.
 *
 * Excluded by design (see spec #161): active sessions, password-reset and email-verification
 * tokens, pending 2FA challenges, old export jobs/files, and the host-bound panel license.
 */
export const MIGRATION_ENTITY_TABLES = [
  "tenant_settings",
  "tenant_branding",
  "staff_users",
  "member_users",
  "member_wallets",
  "member_ledger_transactions",
  "member_api_keys",
  "model_aliases",
  "model_sell_prices",
  "plans",
  "plan_purchases",
  "member_entitlements",
  "vouchers",
  "voucher_redemptions",
  "referral_rules",
  "referral_rewards",
  "announcements",
  "announcement_dismissals",
  "assets",
  "tenant_domains",
  "webhook_endpoints",
  "webhook_deliveries",
  "inbound_payment_webhooks",
  "tenant_payment_gateways",
  "payment_transactions",
  "tenant_email_settings",
  "reseller_credentials",
  "notifications",
  "request_logs",
  "audit_logs",
] as const;

export type MigrationEntityTable = (typeof MIGRATION_ENTITY_TABLES)[number];

export const MIGRATION_ENTITY_SET: ReadonlySet<string> = new Set(MIGRATION_ENTITY_TABLES);

export function tablePartPath(table: MigrationEntityTable): string {
  return `tables/${table}.jsonl`;
}

export const ENTITY_PART_PATH_RE = /^tables\/([a-z0-9_]+)\.jsonl$/;
export const ASSET_PART_PATH_RE = /^assets\/[A-Za-z0-9._-]+$/;

export const ASSET_KINDS = ["logo", "favicon", "og", "other"] as const;
export type MigrationAssetKind = (typeof ASSET_KINDS)[number];

export const ASSET_MIMES = ["image/png", "image/webp"] as const;
export type MigrationAssetMime = (typeof ASSET_MIMES)[number];
