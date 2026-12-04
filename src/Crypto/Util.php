<?php

declare(strict_types=1);

namespace Latch\Opaque\Crypto;

use Latch\Opaque\Exception\ProtocolException;

final class Util
{
    public static function b64(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public static function unb64(string $value): string
    {
        $value = strtr($value, '-_', '+/');
        $padding = strlen($value) % 4;
        if ($padding !== 0) {
            $value .= str_repeat('=', 4 - $padding);
        }
        $decoded = base64_decode($value, true);
        if ($decoded === false) {
            throw new ProtocolException('Invalid base64 value');
        }
        return $decoded;
    }

    public static function jsonEncode(array $value): string
    {
        try {
            return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $e) {
            throw new ProtocolException('Unable to encode protocol message', 0, $e);
        }
    }

    public static function jsonDecode(string $value): array
    {
        try {
            $decoded = json_decode($value, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new ProtocolException('Invalid protocol message', 0, $e);
        }
        if (!is_array($decoded)) {
            throw new ProtocolException('Protocol message must be an object');
        }
        return $decoded;
    }

    public static function requireString(array $message, string $field, int $min = 1, ?int $max = null): string
    {
        if (!isset($message[$field]) || !is_string($message[$field])) {
            throw new ProtocolException("Missing protocol field: {$field}");
        }
        $length = strlen($message[$field]);
        if ($length < $min || ($max !== null && $length > $max)) {
            throw new ProtocolException("Invalid protocol field: {$field}");
        }
        return $message[$field];
    }
}
