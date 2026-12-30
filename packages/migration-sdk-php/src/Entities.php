<?php

declare(strict_types=1);

namespace Menvora\Migration;

final class Entities
{
    public const FORMAT_VERSION = 'menvora-migration-bundle/1';
    public const SOURCE_PANELS = ['hosted', 'custom_vps', 'custom_laravel', 'custom_mandiri'];
    public const ASSET_KINDS = ['logo', 'favicon', 'og', 'other'];
    public const ASSET_MIMES = ['image/png', 'image/webp'];
    public const SINGLETON_TABLES = ['tenant_settings', 'tenant_branding', 'referral_rules', 'tenant_email_settings'];

    public const TABLES = [
        'tenant_settings',
        'tenant_branding',
        'staff_users',
        'member_users',
        'member_wallets',
        'member_ledger_transactions',
        'member_api_keys',
        'model_aliases',
        'model_sell_prices',
        'plans',
        'plan_purchases',
        'member_entitlements',
        'vouchers',
        'voucher_redemptions',
        'referral_rules',
        'referral_rewards',
        'announcements',
        'announcement_dismissals',
        'assets',
        'tenant_domains',
        'webhook_endpoints',
        'webhook_deliveries',
        'inbound_payment_webhooks',
        'tenant_payment_gateways',
        'payment_transactions',
        'tenant_email_settings',
        'reseller_credentials',
        'notifications',
        'request_logs',
        'audit_logs',
    ];

    public static function tablePartPath(string $table): string
    {
        return 'tables/' . $table . '.jsonl';
    }
}
