<?php

declare(strict_types=1);

namespace Latch\Opaque\Client;

use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\OPRF\Ristretto255;
use Latch\Opaque\Protocol\Ake;

/** RFC 9807 client using the ristretto255-SHA512 profile. */
class Client
{
    private string $context;
    private ?string $serverIdentity;
    /** @var callable(string): string */
    private $stretch;
    private array $registration = [];
    private array $logins = [];
    private ?string $sessionKey = null;
    private ?string $exportKey = null;

    public function __construct(string $context = '', ?string $serverIdentity = null, ?callable $stretch = null)
    {
        $this->context = $context;
        $this->serverIdentity = $serverIdentity;
        $this->stretch = $stretch ?? static fn(string $oprfOutput): string => $oprfOutput;
    }

    public function registerStart(string $username, string $password): array
    {
        $this->checkCredentials($username, $password);
        $blind = Ristretto255::blind($password);
        $this->registration[$username] = ['password' => $password, 'blind' => $blind['blind']];
        $blinded = Util::b64($blind['blinded']);
        return ['type' => 'registration_request', 'username' => $username, 'credential_identifier' => $username, 'blinded_message' => $blinded, 'blinded' => $blinded];
    }

    public function registerFinish(array|string $response): array
    {
        $response = $this->decode($response);
        $username = Util::requireString($response, 'username');
        $state = $this->registration[$username] ?? null;
        if ($state === null) {
            throw new ProtocolException('Unknown registration state');
        }
        $evaluated = $this->readB64($response, ['evaluated_message', 'evaluated'], 32);
        $serverPublic = $this->readB64($response, ['server_public_key'], 32);
        $randomizedPassword = $this->randomizedPassword(Ristretto255::finalize($state['password'], $state['blind'], $evaluated));
        $sealed = Envelope::store($randomizedPassword, $serverPublic, $this->serverIdentity ?? $serverPublic, $username);
        $this->exportKey = $sealed['export_key'];
        unset($this->registration[$username]);
        return ['type' => 'registration_upload', 'username' => $username, 'credential_identifier' => $username, 'envelope' => Util::b64($sealed['envelope']), 'client_public_key' => Util::b64($sealed['client_public']), 'masking_key' => Util::b64($sealed['masking_key'])];
    }

    public function loginStart(string $username, string $password): array
    {
        $this->checkCredentials($username, $password);
        $blind = Ristretto255::blind($password);
        $requestId = Util::b64(random_bytes(16));
        $clientSecret = Ristretto255::randomScalar();
        $clientShare = Ristretto255::baseMultiply($clientSecret);
        $clientNonce = random_bytes(32);
        $this->logins[$requestId] = ['username' => $username, 'password' => $password, 'blind' => $blind['blind'], 'client_secret' => $clientSecret, 'client_share' => $clientShare, 'client_nonce' => $clientNonce, 'blinded' => $blind['blinded']];
        $blinded = Util::b64($blind['blinded']);
        return ['type' => 'KE1', 'request_id' => $requestId, 'username' => $username, 'credential_identifier' => $username, 'credential_request' => ['blinded_message' => $blinded], 'auth_request' => ['client_nonce' => Util::b64($clientNonce), 'client_public_keyshare' => Util::b64($clientShare)], 'blinded_message' => $blinded, 'blinded' => $blinded, 'client_nonce' => Util::b64($clientNonce), 'client_public_keyshare' => Util::b64($clientShare)];
    }

    public function loginFinish(array|string $response): array
    {
        $response = $this->decode($response);
        $requestId = Util::requireString($response, 'request_id');
        $state = $this->logins[$requestId] ?? null;
        if ($state === null) {
            throw new ProtocolException('Unknown login state');
        }
        $evaluated = $this->readB64($response, ['evaluated_message', 'evaluated'], 32);
        $maskingNonce = $this->readB64($response, ['masking_nonce'], 32);
        $masked = $this->readB64($response, ['masked_response'], 32 + Envelope::NONCE_BYTES + Envelope::AUTH_TAG_BYTES);
        $advertisedServerPublic = isset($response['server_public_key']) ? $this->readB64($response, ['server_public_key'], 32) : null;
        $randomizedPassword = $this->randomizedPassword(Ristretto255::finalize($state['password'], $state['blind'], $evaluated));
        $maskingKey = HKDF::expand($randomizedPassword, 'MaskingKey', 64);
        $clear = Ake::xor($masked, HKDF::expand($maskingKey, $maskingNonce . 'CredentialResponsePad', strlen($masked)));
        $serverPublic = substr($clear, 0, 32);
        if ($advertisedServerPublic !== null && !hash_equals($advertisedServerPublic, $serverPublic)) {
            throw new ProtocolException('Invalid credential response');
        }
        $envelope = substr($clear, 32);
        $serverIdentity = $this->serverIdentity ?? $serverPublic;
        $credentials = Envelope::recover($randomizedPassword, $serverPublic, $envelope, $serverIdentity, $state['username']);
        $serverNonce = $this->readB64($response, ['server_nonce'], 32);
        $serverShare = $this->readB64($response, ['server_public_keyshare'], 32);
        $credentialRaw = $evaluated . $maskingNonce . $masked;
        $ke1Raw = $state['blinded'] . $state['client_nonce'] . $state['client_share'];
        $preamble = Ake::preamble($this->context, $state['username'], $ke1Raw, $serverIdentity, $credentialRaw, $serverNonce, $serverShare);
        $keys = Ake::deriveKeys(Ristretto255::multiply($state['client_secret'], $serverShare) . Ristretto255::multiply($state['client_secret'], $serverPublic) . Ristretto255::multiply($credentials['client_private'], $serverShare), $preamble);
        $serverMac = $this->readB64($response, ['server_mac'], 64);
        $transcriptHash = hash('sha512', $preamble, true);
        if (!hash_equals(hash_hmac('sha512', $transcriptHash, $keys['km2'], true), $serverMac)) {
            unset($this->logins[$requestId]);
            throw new ProtocolException('Server authentication failed');
        }
        $clientMac = hash_hmac('sha512', hash('sha512', $preamble . $serverMac, true), $keys['km3'], true);
        $this->sessionKey = $keys['session_key'];
        $this->exportKey = $credentials['export_key'];
        unset($this->logins[$requestId]);
        return ['type' => 'KE3', 'request_id' => $requestId, 'client_mac' => Util::b64($clientMac), 'auth' => Util::b64($clientMac)];
    }

    public function completeLogin(array|string $response = []): string
    {
        if ($this->sessionKey === null) {
            throw new ProtocolException('Login has not completed');
        }
        return $this->sessionKey;
    }

    public function getSessionKey(): ?string
    {
        return $this->sessionKey;
    }
    public function getExportKey(): ?string
    {
        return $this->exportKey;
    }

    private function randomizedPassword(string $oprfOutput): string
    {
        $stretched = ($this->stretch)($oprfOutput);
        if (!is_string($stretched) || $stretched === '') {
            throw new ProtocolException('Password stretcher returned invalid output');
        }
        return HKDF::extract($oprfOutput . $stretched, '');
    }

    private function checkCredentials(string $username, string $password): void
    {
        if ($username === '' || strlen($username) > 65535 || $password === '') {
            throw new ProtocolException('Username and password are required');
        }
    }

    private function decode(array|string $value): array
    {
        return is_string($value) ? Util::jsonDecode($value) : $value;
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
