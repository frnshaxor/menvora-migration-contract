<?php

declare(strict_types=1);

namespace Menvora\Migration;

/** Small decimal-integer helper for money fields (never floats). */
final class Decimal
{
    public static function isValid(mixed $value): bool
    {
        return is_string($value) && preg_match('/^-?[0-9]{1,18}$/', $value) === 1;
    }

    public static function parse(mixed $value): string
    {
        if (!self::isValid($value)) {
            throw new MigrationException('invariant_violation', 'Invalid decimal integer field');
        }
        return $value === '-0' ? '0' : $value;
    }

    public static function add(string $a, string $b): string
    {
        if (function_exists('bcadd')) {
            return bcadd($a, $b, 0);
        }
        return (string) ((int) $a + (int) $b);
    }

    public static function sub(string $a, string $b): string
    {
        if (function_exists('bcsub')) {
            return bcsub($a, $b, 0);
        }
        return (string) ((int) $a - (int) $b);
    }

    public static function cmp(string $a, string $b): int
    {
        if (function_exists('bccomp')) {
            return bccomp($a, $b, 0);
        }
        return ((int) $a) <=> ((int) $b);
    }

    public static function isNegative(string $value): bool
    {
        return self::cmp($value, '0') < 0;
    }
}
