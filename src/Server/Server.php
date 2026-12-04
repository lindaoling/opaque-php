<?php

declare(strict_types=1);

namespace Latch\Opaque\Server;

use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\OPRF\Ristretto255;
use Latch\Opaque\Protocol\Ake;

/** RFC 9807 server using the ristretto255-SHA512 profile. */
class Server
{
    private string $oprfSeed;
    private string $staticSecret;
    private string $staticPublic;
    private string $context;
    private string $serverIdentity;
    private array $records = [];
    private array $logins = [];
    private ?string $sessionKey = null;
    private array $fakeRecord;

    public function __construct(?string $oprfSeed = null, ?string $staticKeyPair = null, string $context = '', ?string $serverIdentity = null)
    {
        $this->oprfSeed = $oprfSeed ?? random_bytes(64);
        if (strlen($this->oprfSeed) < 32) {
            throw new ProtocolException('OPRF seed must contain at least 32 bytes');
        }
        if ($staticKeyPair !== null && strlen($staticKeyPair) === 32) {
            // RFC 9807 supplies the server's static Ristretto private key as a scalar.
            $this->staticSecret = $staticKeyPair;
        } elseif ($staticKeyPair !== null && strlen($staticKeyPair) === 64) {
            // Preserve compatibility with callers that supplied a sodium box keypair.
            $this->staticSecret = Ristretto255::deriveKey(
                sodium_crypto_box_secretkey($staticKeyPair),
                'OPAQUE-DeriveDiffieHellmanKeyPair',
            );
        } elseif ($staticKeyPair === null) {
            $this->staticSecret = Ristretto255::randomScalar();
        } else {
            throw new ProtocolException('Server private key must be 32-byte Ristretto scalar');
        }
        if ($this->staticSecret === str_repeat("\0", 32)) {
            throw new ProtocolException('Server private key must be non-zero');
        }
        $this->staticPublic = Ristretto255::baseMultiply($this->staticSecret);
        $this->context = $context;
        $this->serverIdentity = $serverIdentity ?? $this->staticPublic;
        $this->fakeRecord = ['client_public_key' => Ristretto255::baseMultiply(Ristretto255::randomScalar()), 'masking_key' => random_bytes(64), 'envelope' => str_repeat("\0", Envelope::NONCE_BYTES + Envelope::AUTH_TAG_BYTES)];
    }

    public function getPublicKey(): string
    {
        return $this->staticPublic;
    }

    public function registerRespond(array|string $request): array
    {
        $request = $this->decode($request);
        $identifier = $this->identifier($request);
        $blinded = $this->readB64($request, ['blinded_message', 'blinded'], 32);
        $evaluated = Ristretto255::evaluate($blinded, $this->oprfKeyFor($identifier));
        return ['type' => 'registration_response', 'username' => $identifier, 'credential_identifier' => $identifier, 'evaluated_message' => Util::b64($evaluated), 'evaluated' => Util::b64($evaluated), 'server_public_key' => Util::b64($this->staticPublic)];
    }

    public function register(array|string $upload): void
    {
        $upload = $this->decode($upload);
        $identifier = $this->identifier($upload);
        $envelope = $this->readB64($upload, ['envelope'], Envelope::NONCE_BYTES + Envelope::AUTH_TAG_BYTES);
        $clientPublic = $this->readB64($upload, ['client_public_key'], 32);
        $maskingKey = $this->readB64($upload, ['masking_key'], 64);
        $this->records[$identifier] = ['client_public_key' => $clientPublic, 'client_public' => $clientPublic, 'masking_key' => $maskingKey, 'envelope' => $envelope];
    }

    public function loginRespond(array|string $request): array
    {
        $request = $this->decode($request);
        $identifier = $this->identifier($request);
        $requestId = Util::requireString($request, 'request_id');
        $blinded = $this->readB64($request, ['blinded_message', 'blinded'], 32);
        $clientNonce = $this->readB64($request, ['client_nonce'], 32);
        $clientShare = $this->readB64($request, ['client_public_keyshare'], 32);
        $record = $this->records[$identifier] ?? $this->fakeRecord;
        $evaluated = Ristretto255::evaluate($blinded, $this->oprfKeyFor($identifier));
        $maskingNonce = random_bytes(32);
        $credentialResponse = $evaluated . $maskingNonce;
        $clear = $this->staticPublic . $record['envelope'];
        $pad = HKDF::expand($record['masking_key'], $maskingNonce . 'CredentialResponsePad', strlen($clear));
        $masked = Ake::xor($clear, $pad);
        $serverNonce = random_bytes(32);
        $serverShareSecret = Ristretto255::randomScalar();
        $serverShare = Ristretto255::baseMultiply($serverShareSecret);
        $ke1Raw = $blinded . $clientNonce . $clientShare;
        $credentialRaw = $credentialResponse . $masked;
        $preamble = Ake::preamble($this->context, $identifier, $ke1Raw, $this->serverIdentity, $credentialRaw, $serverNonce, $serverShare);
        $keys = Ake::deriveKeys($this->dh($serverShareSecret, $clientShare) . $this->dh($this->staticSecret, $clientShare) . $this->dh($serverShareSecret, $record['client_public_key']), $preamble);
        $transcriptHash = hash('sha512', $preamble, true);
        $serverMac = hash_hmac('sha512', $transcriptHash, $keys['km2'], true);
        $this->logins[$requestId] = ['expected_client_mac' => hash_hmac('sha512', hash('sha512', $preamble . $serverMac, true), $keys['km3'], true), 'session_key' => $keys['session_key']];
        return ['type' => 'KE2', 'request_id' => $requestId, 'evaluated_message' => Util::b64($evaluated), 'masking_nonce' => Util::b64($maskingNonce), 'masked_response' => Util::b64($masked), 'server_nonce' => Util::b64($serverNonce), 'server_public_keyshare' => Util::b64($serverShare), 'server_mac' => Util::b64($serverMac), 'credential_response' => Util::b64($credentialRaw), 'ke1' => Util::b64($ke1Raw)];
    }

    public function loginFinish(array|string $request): array
    {
        $request = $this->decode($request);
        $requestId = Util::requireString($request, 'request_id');
        $state = $this->logins[$requestId] ?? null;
        if ($state === null) {
            throw new ProtocolException('Unknown login state');
        }
        $clientMac = $this->readB64($request, ['client_mac', 'auth'], 64);
        if (!hash_equals($state['expected_client_mac'], $clientMac)) {
            unset($this->logins[$requestId]);
            throw new ProtocolException('Client authentication failed');
        }
        $this->sessionKey = $state['session_key'];
        unset($this->logins[$requestId]);
        return ['type' => 'login_complete', 'request_id' => $requestId];
    }

    public function getSessionKey(): ?string
    {
        return $this->sessionKey;
    }

    private function oprfKeyFor(string $identifier): string
    {
        $seed = HKDF::expand($this->oprfSeed, $identifier . 'OprfKey', 32);
        return Ristretto255::deriveKey($seed, 'OPAQUE-DeriveKeyPair');
    }

    private function dh(string $secret, string $public): string
    {
        if (strlen($secret) !== 32 || strlen($public) !== 32) {
            throw new ProtocolException('Invalid Ristretto key length');
        }
        return Ristretto255::multiply($secret, $public);
    }

    private function decode(array|string $value): array
    {
        return is_string($value) ? Util::jsonDecode($value) : $value;
    }

    private function identifier(array $message): string
    {
        if (isset($message['username'])) {
            return Util::requireString($message, 'username', 1, 65535);
        }
        return Util::requireString($message, 'credential_identifier', 1, 65535);
    }

    private function readB64(array $message, array $fields, int $length): string
    {
        foreach ($fields as $field) {
            if (isset($message[$field])) {
                $value = Util::unb64((string) $message[$field]);
                if (strlen($value) !== $length) {
                    throw new ProtocolException("Invalid protocol field: {$field}");
                } return $value;
            }
        }
        throw new ProtocolException('Missing protocol field: ' . $fields[0]);
    }
}
