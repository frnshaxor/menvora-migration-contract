<?php

declare(strict_types=1);

namespace Menvora\Migration;

/**
 * Minimal JSON Schema draft 2020-12 validator covering the keywords used by the
 * published manifest schema. It reads the shipped schema file instead of duplicating rules.
 */
final class JsonSchemaValidator
{
    /** @var array<string, mixed>|null */
    private static ?array $schema = null;

    /** @return array<string, mixed> */
    public static function manifestSchema(): array
    {
        if (self::$schema === null) {
            $path = __DIR__ . '/../schema/menvora-migration-bundle-v1.schema.json';
            $raw = file_get_contents($path);
            if ($raw === false) {
                throw new MigrationException('schema_invalid', 'Manifest JSON Schema file is unavailable');
            }
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) {
                throw new MigrationException('schema_invalid', 'Manifest JSON Schema file is invalid');
            }
            self::$schema = $decoded;
        }
        return self::$schema;
    }

    /** @return list<string> */
    public static function validate(mixed $value, ?array $schema = null): array
    {
        $errors = [];
        self::validateNode($value, $schema ?? self::manifestSchema(), '/', $errors);
        return $errors;
    }

    /**
     * @param list<string> $errors
     */
    private static function validateNode(mixed $value, array $schema, string $path, array &$errors): void
    {
        if (array_key_exists('const', $schema)) {
            if ($value !== $schema['const']) {
                $errors[] = $path . ': const';
            }
            return;
        }
        if (isset($schema['enum']) && is_array($schema['enum'])) {
            $matched = false;
            foreach ($schema['enum'] as $allowed) {
                if ($value === $allowed) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                $errors[] = $path . ': enum';
                return;
            }
        }
        if (isset($schema['type']) && is_string($schema['type'])) {
            $validType = match ($schema['type']) {
                'object' => is_array($value) && ($value === [] || !array_is_list($value)),
                'array' => is_array($value) && array_is_list($value),
                'string' => is_string($value),
                'integer' => is_int($value),
                'number' => is_int($value) || is_float($value),
                'boolean' => is_bool($value),
                'null' => $value === null,
                default => true,
            };
            if (!$validType) {
                $errors[] = $path . ': type';
                return;
            }
        }
        if (is_string($value)) {
            if (isset($schema['minLength']) && mb_strlen($value) < $schema['minLength']) {
                $errors[] = $path . ': minLength';
            }
            if (isset($schema['pattern']) && is_string($schema['pattern'])) {
                $pattern = '~' . str_replace('~', '\\~', $schema['pattern']) . '~u';
                if (@preg_match($pattern, $value) !== 1) {
                    $errors[] = $path . ': pattern';
                }
            }
        }
        if (is_int($value) || is_float($value)) {
            if (isset($schema['minimum']) && $value < $schema['minimum']) {
                $errors[] = $path . ': minimum';
            }
            if (isset($schema['maximum']) && $value > $schema['maximum']) {
                $errors[] = $path . ': maximum';
            }
        }
        if (is_array($value) && array_is_list($value)) {
            if (isset($schema['minItems']) && count($value) < $schema['minItems']) {
                $errors[] = $path . ': minItems';
            }
            if (isset($schema['maxItems']) && count($value) > $schema['maxItems']) {
                $errors[] = $path . ': maxItems';
            }
            if (!empty($schema['uniqueItems'])) {
                $seen = [];
                foreach ($value as $item) {
                    $encoded = json_encode($item, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                    if ($encoded !== false && isset($seen[$encoded])) {
                        $errors[] = $path . ': uniqueItems';
                        break;
                    }
                    if ($encoded !== false) {
                        $seen[$encoded] = true;
                    }
                }
            }
            if (isset($schema['items']) && is_array($schema['items'])) {
                foreach ($value as $index => $item) {
                    self::validateNode($item, $schema['items'], $path . '/' . $index, $errors);
                }
            }
            if (isset($schema['contains']) && is_array($schema['contains'])) {
                $matched = false;
                foreach ($value as $index => $item) {
                    $subErrors = [];
                    self::validateNode($item, $schema['contains'], $path . '/' . $index, $subErrors);
                    if ($subErrors === []) {
                        $matched = true;
                        break;
                    }
                }
                if (!$matched) {
                    $errors[] = $path . ': contains';
                }
            }
        }
        if (is_array($value) && ($value === [] || !array_is_list($value))) {
            if (isset($schema['required']) && is_array($schema['required'])) {
                foreach ($schema['required'] as $required) {
                    if (!array_key_exists($required, $value)) {
                        $errors[] = $path . ': required ' . $required;
                    }
                }
            }
            $properties = isset($schema['properties']) && is_array($schema['properties']) ? $schema['properties'] : [];
            if (($schema['additionalProperties'] ?? true) === false) {
                foreach (array_keys($value) as $key) {
                    if (!array_key_exists($key, $properties)) {
                        $errors[] = $path . ': additionalProperties';
                    }
                }
            }
            foreach ($properties as $key => $propertySchema) {
                if (array_key_exists($key, $value) && is_array($propertySchema)) {
                    self::validateNode($value[$key], $propertySchema, $path . '/' . $key, $errors);
                }
            }
        }
        if (isset($schema['allOf']) && is_array($schema['allOf'])) {
            foreach ($schema['allOf'] as $subSchema) {
                if (is_array($subSchema)) {
                    self::validateNode($value, $subSchema, $path, $errors);
                }
            }
        }
    }
}
