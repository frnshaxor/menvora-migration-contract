import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { expect } from "vitest";
import {
  buildBundleFromFixtureDirectory,
  emptyExampleSchema,
  loadFixtureDirectory,
  type ExampleMember,
  type ExampleSchema,
} from "../src/index.js";

const execFileAsync = promisify(execFile);

export const FIXTURE_DIR = fileURLToPath(
  new URL("../../../apps/api/fixtures/migration-bundle-v1", import.meta.url),
);
export const PHP_DIR = fileURLToPath(new URL("../../migration-sdk-php", import.meta.url));
export const PASSPHRASE = "correct horse battery staple fixture";
export const FAST_KDF = { memoryKiB: 8192, timeCost: 1, parallelism: 1 } as const;

export async function buildFixtureBundle(
  options: { chunkSize?: number; passphrase?: string; dir?: string } = {},
): Promise<{ bundle: Buffer; manifest: Awaited<ReturnType<typeof loadFixtureDirectory>>["manifest"] }> {
  return buildBundleFromFixtureDirectory(options.dir ?? FIXTURE_DIR, options.passphrase ?? PASSPHRASE, {
    chunkSize: options.chunkSize ?? 4096,
    kdf: FAST_KDF,
  });
}

export async function runPhp(
  script: string,
  args: string[],
  options: { passphrase?: string; cwd?: string } = {},
): Promise<{ stdout: string; stderr: string }> {
  try {
    return await execFileAsync("php", [join(PHP_DIR, "bin", script), ...args], {
      cwd: options.cwd ?? PHP_DIR,
      env: {
        ...process.env,
        MENVORA_BUNDLE_PASSPHRASE: options.passphrase ?? PASSPHRASE,
      },
      maxBuffer: 20 * 1024 * 1024,
    });
  } catch (error) {
    const failure = error as { stdout?: string; stderr?: string; message?: string };
    throw new Error(
      `PHP ${script} failed: ${failure.message ?? "unknown"}\nstdout: ${failure.stdout ?? ""}\nstderr: ${failure.stderr ?? ""}`,
    );
  }
}

export async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "menvora-migration-conformance-"));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export function assertGoldenConformance(summary: Record<string, unknown>): void {
  expect(summary.migrationId).toBe("16200000-0000-4000-8000-000000000162");
  expect(summary.counts).toEqual({
    tenant_settings: 1,
    tenant_branding: 1,
    staff_users: 2,
    member_users: 2,
    member_wallets: 2,
    member_ledger_transactions: 8,
    member_api_keys: 2,
    model_aliases: 1,
    model_sell_prices: 1,
    plans: 2,
    plan_purchases: 2,
    member_entitlements: 1,
    vouchers: 1,
    voucher_redemptions: 1,
    referral_rules: 1,
    referral_rewards: 1,
    announcements: 1,
    announcement_dismissals: 1,
    assets: 2,
    tenant_domains: 1,
    webhook_endpoints: 1,
    webhook_deliveries: 1,
    inbound_payment_webhooks: 1,
    tenant_payment_gateways: 1,
    payment_transactions: 1,
    tenant_email_settings: 1,
    reseller_credentials: 1,
    notifications: 1,
    request_logs: 2,
    audit_logs: 2,
  });
  expect(summary.totalAvailable).toBe("50000000000");
  expect(summary.totalReserved).toBe("0");
  expect(summary.totalLedgerRows).toBe(8);
  expect(summary.ownerEmail).toBe("owner@example.test");
  expect(summary.memberEmails).toEqual(["alice@example.test", "bob@example.test"]);
  expect(summary.platformSubdomains).toBe(0);
  expect(summary.assets).toEqual([
    {
      id: "00000000-0000-4000-8000-00000000c001",
      kind: "logo",
      mime: "image/png",
      sha256: "431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460",
      byteSize: 68,
      contentSha256: "431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460",
    },
    {
      id: "00000000-0000-4000-8000-00000000c002",
      kind: "favicon",
      mime: "image/png",
      sha256: "e25ee002218606bc42b55e38c01ece666dec1518c891550398483cb8aecc199e",
      byteSize: 68,
      contentSha256: "e25ee002218606bc42b55e38c01ece666dec1518c891550398483cb8aecc199e",
    },
  ]);
}

export function targetWithExistingAlice(): ExampleSchema {
  const state = emptyExampleSchema();
  state.panelLicense = "LICENSE-EXAMPLE-TARGET";
  const aliceTargetId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const alice: ExampleMember = {
    id: aliceTargetId,
    memberRef: "TGT-ALICE-001",
    email: "alice@example.test",
    name: "Alice Target",
    status: "active",
    passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$Zml4dHVyZXNhbHQ$ZmFrZWhhc2hmaXh0dXJlMDAwMDAwMDAwMDAwMDAwMDA",
    referralCode: "TGTALICE",
    wallet: {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      availableBalance: "1000000000",
      reservedBalance: "0",
      version: "1",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    },
    ledger: [
      {
        id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        memberId: aliceTargetId,
        type: "topup",
        amount: "1000000000",
        reservedDelta: "0",
        balanceAfter: "1000000000",
        reservedAfter: "0",
        walletVersion: "1",
        idempotencyKey: "target-alice-existing",
        createdAt: "2026-12-01T00:00:00.000Z",
      },
    ],
    apiKeys: [],
  };
  state.members = [alice];
  state.aliases = [
    {
      id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      alias: "target/only-alias",
      targetPublicModelId: "target/only-model",
    },
  ];
  return state;
}

export async function writeBundle(dir: string, name: string, bundle: Buffer): Promise<string> {
  const path = join(dir, name);
  await writeFile(path, bundle);
  return path;
}

export async function readJson(path: string): Promise<Record<string, unknown>> {
  return JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
}
