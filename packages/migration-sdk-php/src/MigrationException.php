<?php

declare(strict_types=1);

namespace Menvora\Migration;

/**
 * Generic migration error. Messages never include the passphrase, plaintext secrets,
 * row contents, or raw crypto-library errors.
 */
final class MigrationException extends \RuntimeException
{
    /** @var array<string, mixed>|null */
    public ?array $report = null;

    public function __construct(
        public readonly string $errorCode,
        string $message,
    ) {
        parent::__construct($message);
    }
}
