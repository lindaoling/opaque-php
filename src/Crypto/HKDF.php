<?php

declare(strict_types=1);

namespace Latch\Opaque\Crypto;

use Latch\Opaque\Exception\OpaqueException;

/** RFC 5869 HKDF using SHA-512. */
final class HKDF
{
    public static function extract(string $ikm, string $salt = ''): string
    {
        return hash_hmac('sha512', $ikm, $salt === '' ? str_repeat("\0", 64) : $salt, true);
    }

    public static function expand(string $prk, string $info, int $length): string
    {
        if ($length < 0 || $length > 255 * 64) {
            throw new OpaqueException('HKDF output length is invalid');
        }
        $out = '';
        $previous = '';
        for ($i = 1; strlen($out) < $length; $i++) {
            $previous = hash_hmac('sha512', $previous . $info . chr($i), $prk, true);
            $out .= $previous;
        }
        return substr($out, 0, $length);
    }

    public static function derive(string $ikm, string $info, int $length, string $salt = ''): string
    {
        return self::expand(self::extract($ikm, $salt), $info, $length);
    }

    /** RFC 8446-style Expand-Label with the OPAQUE label prefix. */
    public static function expandLabel(string $secret, string $label, string $context, int $length): string
    {
        $fullLabel = 'OPAQUE-' . $label;
        if (strlen($fullLabel) > 255 || strlen($context) > 255 || $length > 65535) {
            throw new OpaqueException('Invalid HKDF label parameters');
        }
        $encoded = pack('n', $length) . chr(strlen($fullLabel)) . $fullLabel . chr(strlen($context)) . $context;
        return self::expand($secret, $encoded, $length);
    }
}
