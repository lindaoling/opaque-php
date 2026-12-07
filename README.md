# OPAQUE for PHP

Framework-independent PHP 8.1+ implementation of the OPAQUE augmented Password-Authenticated Key Exchange protocol described by [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807).

RFC 9807 was published by the IRTF CFRG as an Informational RFC. It is not an IETF Standards Track specification.

[简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · [Deutsch](README.de.md)

OPAQUE lets a client prove knowledge of a password without sending the password to the server. Registration stores an OPAQUE record containing an envelope, a masking key, and a derived client public key. Login uses a Ristretto255 OPRF, a masked credential response, and a three-message 3DH exchange.

RFC 9807 requires registration to run over an authenticated, confidential channel. The SDK implements the protocol messages and cryptographic state transitions and leaves transport, record persistence, rate limiting, and account policy to the host application.

## Requirements

- PHP 8.1 or newer
- `ext-sodium` with Ristretto255 support
- Composer

PHP 8.1 or newer is required because the SDK uses PHP's Ristretto255 sodium primitives.

The default profile is `ristretto255-SHA512`, HKDF-SHA-512, HMAC-SHA-512, SHA-512, and Ristretto255 3DH with the RFC Identity KSF. Applications should inject a fixed, independently reviewed Argon2id or scrypt KSF callback for password-hardening deployments.

## Install

```bash
composer require latch/opaque
```

## Registration and login

```php
use Latch\Opaque\Client\Client;
use Latch\Opaque\Server\Server;

$server = new Server();
$client = new Client();

$registrationResponse = $server->registerRespond(
    $client->registerStart('alice', 'correct horse battery staple')
);
$server->register($client->registerFinish($registrationResponse));

$ke2 = $server->loginRespond(
    $client->loginStart('alice', 'correct horse battery staple')
);
$ke3 = $client->loginFinish($ke2);
$server->loginFinish($ke3);

assert($client->getSessionKey() === $server->getSessionKey());
```

Protocol messages are PHP arrays. `Latch\Opaque\Protocol\Message` can encode them as JSON with URL-safe base64 fields for transport over an application protocol. Storage is deliberately left to the host application.

The [`examples/`](examples/README.md) directory contains standalone scripts for registration and login, JSON transport, custom KSFs, context and identity binding, OPRF, envelopes, HKDF, AKE helpers, encoding utilities, validation errors, fake records, and compatibility aliases.

## Architecture

The client owns password and blind state. The server owns the OPRF seed, static AKE key, and credential records. `OPRF\Ristretto255`, `Envelope`, and `Protocol\Ake` contain the protocol primitives used by the client and server facades.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: RegistrationRequest
    S-->>C: RegistrationResponse
    C->>S: RegistrationRecord
    C->>S: KE1
    S-->>C: KE2
    C->>S: KE3
    S-->>C: Session key accepted
```

## KSF configuration

The default client uses the RFC Identity KSF so protocol tests remain portable. A deployment can provide a fixed KSF callback to both client instances used for registration and login.

```php
$ksf = static fn (string $value): string => sodium_crypto_pwhash(
    64,
    $value,
    str_repeat("\0", 16),
    1,
    2 ** 21,
    SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
);
$client = new Client('', null, $ksf);
```

## Security properties and operational notes

- Passwords and OPRF blind values stay in client state and are not included in protocol messages.
- Credential responses are masked so registered and unregistered identifiers receive the same message shape.
- Authentication failures are checked with constant-time comparisons.
- `getSessionKey()` must only be used after `Server::loginFinish()` accepts KE3.
- Keep `oprf_seed`, the server private key, and credential records in protected storage. Do not log protocol messages that contain records or public-key shares.
- The package exposes the RFC 9807 Ristretto255 profile. P-256 is not silently substituted when the required sodium primitives are unavailable.

The test suite checks both Ristretto255-SHA512 OPRF vectors from RFC 9497 Appendix A.1.1 and selected registration, envelope, and 3DH outputs from RFC 9807 Appendix C.1.2. It also covers registration and login between SDK clients and servers, malformed and tampered messages, wrong passwords, replay rejection, and fake-record handling. Independent cryptographic review and full RFC 9807 Appendix C verification remain outside this test suite.

## Development

```bash
composer install
composer cs-check
composer lint
composer static-analysis
composer test
```

With Xdebug installed, run line, branch, and path coverage on the library source:

```bash
php -d xdebug.mode=coverage vendor/bin/phpunit --coverage-filter src --coverage-text --path-coverage
```

## License

MIT. See [LICENSE](LICENSE).
