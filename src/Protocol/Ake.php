<?php

declare(strict_types=1);

namespace Latch\Opaque\Protocol;

use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Exception\ProtocolException;

/** RFC 9807 OPAQUE-3DH transcript and key schedule helpers. */
final class Ake
{
    public static function preamble(string $context, string $clientIdentity, string $ke1, string $serverIdentity, string $credentialResponse, string $serverNonce, string $serverPublicShare): string
    {
        foreach ([$context, $clientIdentity, $serverIdentity] as $value) {
            if (strlen($value) > 65535) {
                throw new ProtocolException('OPAQUE identity or context is too long');
            }
        }
        return 'OPAQUEv1-' . pack('n', strlen($context)) . $context . pack('n', strlen($clientIdentity)) . $clientIdentity . $ke1 . pack('n', strlen($serverIdentity)) . $serverIdentity . $credentialResponse . $serverNonce . $serverPublicShare;
    }

    public static function deriveKeys(string $ikm, string $preamble): array
    {
        $prk = HKDF::extract($ikm, '');
        $hash = hash('sha512', $preamble, true);
        $handshake = HKDF::expandLabel($prk, 'HandshakeSecret', $hash, 64);
        return ['km2' => HKDF::expandLabel($handshake, 'ServerMAC', '', 64), 'km3' => HKDF::expandLabel($handshake, 'ClientMAC', '', 64), 'session_key' => HKDF::expandLabel($prk, 'SessionKey', $hash, 64)];
    }

    public static function xor(string $a, string $b): string
    {
        if (strlen($a) !== strlen($b)) {
            throw new ProtocolException('Cannot XOR values of different lengths');
        }
        return $a ^ $b;
    }
}
