<?php

declare(strict_types=1);

namespace Latch\Opaque\OPRF;

use Latch\Opaque\Exception\OpaqueException;
use Latch\Opaque\Exception\ProtocolException;

/**
 * Ristretto255 verifiable oblivious PRF primitives used by OPAQUE.
 * The wire representation of a point is the 32-byte canonical Ristretto encoding.
 */
final class Ristretto255
{
    private const CONTEXT = "OPRFV1-\0-ristretto255-SHA512";
    private const HASH_BLOCK_BYTES = 128;
    private const HASH_BYTES = 64;

    public static function randomScalar(): string
    {
        self::ensureAvailable();
        for ($attempt = 0; $attempt < 256; $attempt++) {
            $scalar = sodium_crypto_core_ristretto255_scalar_random();
            if ($scalar !== str_repeat("\0", 32)) {
                return $scalar;
            }
        }
        throw new OpaqueException('Unable to sample a non-zero Ristretto scalar');
    }

    public static function hashToScalar(string $input): string
    {
        self::ensureAvailable();
        return self::hashToScalarWithDst($input, 'HashToScalar-' . self::CONTEXT);
    }

    public static function hashToGroup(string $input): string
    {
        self::ensureAvailable();
        $point = sodium_crypto_core_ristretto255_from_hash(self::expandMessageXmd($input, 'HashToGroup-' . self::CONTEXT, 64));
        if ($point === str_repeat("\0", 32)) {
            throw new ProtocolException('Hash-to-group produced the identity element');
        }
        return $point;
    }

    public static function multiply(string $scalar, string $point): string
    {
        self::ensureAvailable();
        if (strlen($scalar) !== SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES || strlen($point) !== SODIUM_CRYPTO_CORE_RISTRETTO255_BYTES) {
            throw new ProtocolException('Invalid Ristretto scalar or point length');
        }
        if (!sodium_crypto_core_ristretto255_is_valid_point($point) || $point === str_repeat("\0", 32)) {
            throw new ProtocolException('Invalid Ristretto point');
        }
        try {
            return sodium_crypto_scalarmult_ristretto255($scalar, $point);
        } catch (\SodiumException $e) {
            throw new ProtocolException('Invalid Ristretto point', 0, $e);
        }
    }

    public static function baseMultiply(string $scalar): string
    {
        self::ensureAvailable();
        if (strlen($scalar) !== SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES) {
            throw new ProtocolException('Invalid Ristretto scalar length');
        }
        try {
            return sodium_crypto_scalarmult_ristretto255_base($scalar);
        } catch (\SodiumException $e) {
            throw new ProtocolException('Invalid Ristretto scalar', 0, $e);
        }
    }

    public static function blind(string $password): array
    {
        $blind = self::randomScalar();
        $input = self::hashToGroup($password);
        return [
            'blind' => $blind,
            'blinded' => self::multiply($blind, $input),
        ];
    }

    public static function evaluate(string $blinded, string $oprfKey): string
    {
        return self::multiply($oprfKey, $blinded);
    }

    public static function finalize(string $password, string $blind, string $evaluated): string
    {
        if (strlen($blind) !== SODIUM_CRYPTO_CORE_RISTRETTO255_SCALARBYTES) {
            throw new ProtocolException('Invalid Ristretto blind scalar length');
        }
        try {
            $inverse = sodium_crypto_core_ristretto255_scalar_invert($blind);
        } catch (\SodiumException $e) {
            throw new ProtocolException('Invalid Ristretto blind scalar', 0, $e);
        }
        $unblinded = self::multiply($inverse, $evaluated);
        // The final OPRF output is domain separated and independent of the blind.
        $input = pack('n', strlen($password)) . $password . pack('n', strlen($unblinded)) . $unblinded . 'Finalize';
        return hash('sha512', $input, true);
    }

    /** RFC 9497 DeriveKeyPair for the ristretto255-SHA512 suite. */
    public static function deriveKey(string $seed, string $info): string
    {
        self::ensureAvailable();
        if (strlen($seed) !== 32 || strlen($info) > 65535) {
            throw new ProtocolException('Invalid OPRF key derivation input');
        }
        $deriveInput = $seed . pack('n', strlen($info)) . $info;
        for ($counter = 0; $counter <= 255; $counter++) {
            $key = self::hashToScalarWithDst($deriveInput . chr($counter), 'DeriveKeyPair' . self::CONTEXT);
            if ($key !== str_repeat("\0", 32)) {
                return $key;
            }
        }
        throw new OpaqueException('Unable to derive a non-zero OPRF key');
    }

    private static function hashToScalarWithDst(string $input, string $dst): string
    {
        return sodium_crypto_core_ristretto255_scalar_reduce(self::expandMessageXmd($input, $dst, 64));
    }

    /** RFC 9380 section 5.3.1 expand_message_xmd using SHA-512. */
    private static function expandMessageXmd(string $message, string $dst, int $length): string
    {
        if (strlen($dst) > 255 || strlen($message) > 65535 || $length < 0 || $length > 65535) {
            throw new ProtocolException('Invalid hash-to-curve input');
        }
        $ell = (int) ceil($length / self::HASH_BYTES);
        if ($ell > 255) {
            throw new ProtocolException('Hash-to-curve output is too long');
        }
        $dstPrime = $dst . chr(strlen($dst));
        $zPad = str_repeat("\0", self::HASH_BLOCK_BYTES);
        $b0 = hash('sha512', $zPad . $message . pack('n', $length) . "\0" . $dstPrime, true);
        $b1 = hash('sha512', $b0 . "\1" . $dstPrime, true);
        $uniform = $b1;
        for ($i = 2; $i <= $ell; $i++) {
            $previous = substr($uniform, -self::HASH_BYTES);
            $xor = $b0 ^ $previous;
            $uniform .= hash('sha512', $xor . chr($i) . $dstPrime, true);
        }
        return substr($uniform, 0, $length);
    }

    private static function ensureAvailable(): void
    {
        if (!function_exists('sodium_crypto_core_ristretto255_scalar_random')) {
            throw new ProtocolException('This PHP sodium extension does not provide Ristretto255');
        }
    }

}
