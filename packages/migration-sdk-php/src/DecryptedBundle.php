<?php

declare(strict_types=1);

namespace Menvora\Migration;

/** Validated, decrypted bundle data. Plaintext secrets exist only in memory. */
final class DecryptedBundle
{
    /**
     * @param array<string, mixed> $manifest
     * @param array<string, string> $files
     * @param array<string, list<array<string, mixed>>> $tables
     * @param array<string, string> $assets
     */
    public function __construct(
        private readonly array $manifest,
        private readonly array $files,
        private readonly array $tables,
        private readonly array $assets,
    ) {
    }

    /** @return array<string, mixed> */
    public function manifest(): array
    {
        return $this->manifest;
    }

    public function migrationId(): string
    {
        return (string) $this->manifest['migrationId'];
    }

    public function formatVersion(): string
    {
        return (string) $this->manifest['formatVersion'];
    }

    /** @return list<array<string, mixed>> */
    public function table(string $name): array
    {
        return $this->tables[$name] ?? [];
    }

    /** @return array<string, list<array<string, mixed>>> */
    public function tables(): array
    {
        return $this->tables;
    }

    public function asset(string $id): ?string
    {
        return $this->assets[$id] ?? $this->assets[strtolower($id)] ?? null;
    }

    /** @return array<string, string> */
    public function assets(): array
    {
        return $this->assets;
    }

    /** @return array<string, string> */
    public function files(): array
    {
        return $this->files;
    }
}
