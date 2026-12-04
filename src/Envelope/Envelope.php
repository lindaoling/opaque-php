<?php

declare(strict_types=1);

namespace Latch\Opaque\Envelope;

use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Exception\ProtocolException;

/** RFC 9807 Section 4 key recovery envelope. */
final class Envelope
{
    public const NONCE_BYTES = 32;
    public const AUTH_TAG_BYTES = 64;

    public static function store(string $randomizedPassword, string $serverPublicKey, ?string $serverIdentity = null, ?string $clientIdentity = null): array
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $serverIdentity ??= $serverPublicKey;
        $seed = HKDF::expand($randomizedPassword, $nonce . 'PrivateKey', 32);
        $clientPrivate = \Latch\Opaque\OPRF\Ristretto255::deriveKey($seed, 'OPAQUE-DeriveDiffieHellmanKeyPair');
        $clientPublic = \Latch\Opaque\OPRF\Ristretto255::baseMultiply($clientPrivate);
        $clientIdentity ??= $clientPublic;
        $authKey = HKDF::expand($randomizedPassword, $nonce . 'AuthKey', 64);
        $exportKey = HKDF::expand($randomizedPassword, $nonce . 'ExportKey', 64);
        $maskingKey = HKDF::expand($randomizedPassword, 'MaskingKey', 64);
        $authTag = hash_hmac('sha512', self::credentials($nonce, $serverPublicKey, $serverIdentity, $clientIdentity), $authKey, true);
        return ['envelope' => $nonce . $authTag, 'client_private' => $clientPrivate, 'client_public' => $clientPublic, 'masking_key' => $maskingKey, 'export_key' => $exportKey];
    }

    public static function recover(string $randomizedPassword, string $serverPublicKey, string $envelope, ?string $serverIdentity = null, ?string $clientIdentity = null): array
    {
        if (strlen($envelope) !== self::NONCE_BYTES + self::AUTH_TAG_BYTES) {
            throw new ProtocolException('Invalid OPAQUE envelope length');
        }
        $nonce = substr($envelope, 0, self::NONCE_BYTES);
        $tag = substr($envelope, self::NONCE_BYTES);
        $serverIdentity ??= $serverPublicKey;
        $seed = HKDF::expand($randomizedPassword, $nonce . 'PrivateKey', 32);
        $clientPrivate = \Latch\Opaque\OPRF\Ristretto255::deriveKey($seed, 'OPAQUE-DeriveDiffieHellmanKeyPair');
        $clientPublic = \Latch\Opaque\OPRF\Ristretto255::baseMultiply($clientPrivate);
        $clientIdentity ??= $clientPublic;
        $authKey = HKDF::expand($randomizedPassword, $nonce . 'AuthKey', 64);
        $expected = hash_hmac('sha512', self::credentials($nonce, $serverPublicKey, $serverIdentity, $clientIdentity), $authKey, true);
        if (!hash_equals($expected, $tag)) {
            throw new ProtocolException('OPAQUE envelope recovery failed');
        }
        return ['client_private' => $clientPrivate, 'client_public' => $clientPublic, 'export_key' => HKDF::expand($randomizedPassword, $nonce . 'ExportKey', 64)];
    }

    private static function credentials(string $nonce, string $serverPublicKey, string $serverIdentity, string $clientIdentity): string
    {
        if (strlen($serverIdentity) > 65535 || strlen($clientIdentity) > 65535) {
            throw new ProtocolException('OPAQUE identity is too long');
        }
        return $nonce . $serverPublicKey . pack('n', strlen($serverIdentity)) . $serverIdentity . pack('n', strlen($clientIdentity)) . $clientIdentity;
    }
}
