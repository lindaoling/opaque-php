# Latch OPAQUE for PHP

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · Deutsch

Framework-unabhängige PHP-8.1+-Implementierung des OPAQUE-Protokolls für den passwortbasierten, erweiterten authentifizierten Schlüsselaustausch, beschrieben in [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807).

RFC 9807 wurde von der IRTF CFRG als Informational RFC veröffentlicht. Es handelt sich nicht um eine Spezifikation des IETF Standards Track.

OPAQUE ermöglicht es einem Client, den Besitz eines Passwortwissens nachzuweisen, ohne das Passwort an den Server zu senden. Bei der Registrierung wird ein OPAQUE-Datensatz gespeichert, der ein Envelope, einen masking key und einen abgeleiteten öffentlichen Clientschlüssel enthält. Für die Anmeldung werden ein Ristretto255-OPRF, eine maskierte Zugangsdatenantwort und ein dreiteiliger 3DH-Austausch verwendet.

RFC 9807 verlangt, dass die Registrierung über einen authentifizierten und vertraulichen Kanal erfolgt. Das SDK implementiert die Protokollnachrichten und die Übergänge des kryptografischen Zustands. Transport, Speicherung der Datensätze, Ratenbegrenzung und Kontorichtlinien bleiben der Host-Anwendung überlassen.

## Anforderungen

- PHP 8.1 oder neuer
- `ext-sodium` mit Ristretto255-Unterstützung
- Composer

PHP 8.1 oder neuer ist erforderlich, weil das SDK die Ristretto255-Sodium-Primitiven von PHP verwendet.

Das Standardprofil verwendet `ristretto255-SHA512`, HKDF-SHA-512, HMAC-SHA-512, SHA-512 und Ristretto255 3DH mit dem RFC Identity KSF. Für den Einsatz mit Passwort-Härtung sollten Sie einen festen, unabhängig geprüften Argon2id- oder scrypt-KSF-Callback injizieren.

## Installation

```bash
composer require latch/opaque
```

## Registrierung und Anmeldung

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

Protokollnachrichten werden als PHP-Arrays dargestellt. `Latch\Opaque\Protocol\Message` kann sie für die Übertragung über ein Anwendungsprotokoll als JSON kodieren und dabei binäre Felder mit URL-sicherem Base64 darstellen. Die Speicherung bleibt der Host-Anwendung überlassen.

Das Verzeichnis [`examples/`](examples/README.md) enthält eigenständige Skripte für Registrierung und Anmeldung, JSON-Übertragung, benutzerdefinierte KSFs, Kontext- und Identity-Bindung, OPRF, Envelope, HKDF, AKE-Hilfsfunktionen, Kodierungswerkzeuge, Validierungsfehler, fake record und Kompatibilitätsaliase.

## Architektur

Der Client verwaltet den Passwort- und Blind-Zustand. Der Server verwaltet den OPRF-Seed, den statischen AKE-Schlüssel und die Zugangsdatensätze. `OPRF\Ristretto255`, `Envelope` und `Protocol\Ake` enthalten die von den Client- und Server-Fassaden verwendeten Protokollprimitive.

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
    S-->>C: Sitzungsschlüssel akzeptiert
```

## KSF-Konfiguration

Der Standard-Client verwendet den RFC Identity KSF, damit die Protokolltests portabel bleiben. Für die bei Registrierung und Anmeldung verwendeten Client-Instanzen kann derselbe feste KSF-Callback bereitgestellt werden.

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

## Sicherheitseigenschaften und Betriebshinweise

- Passwörter und OPRF-Blindwerte verbleiben im Client-Zustand und werden nicht in Protokollnachrichten aufgenommen.
- Zugangsdatenantworten werden mit dem masking key maskiert, sodass registrierte und nicht registrierte Bezeichner Nachrichten mit derselben Form erhalten.
- Authentifizierungsfehler werden mit Vergleichen in konstanter Zeit geprüft.
- `getSessionKey()` darf erst verwendet werden, nachdem `Server::loginFinish()` KE3 akzeptiert hat.
- Bewahren Sie `oprf_seed`, den privaten Serverschlüssel und die Zugangsdaten-Datensätze in einem geschützten Speicher auf. Protokollieren Sie keine Protokollnachrichten, die Datensätze oder öffentliche Schlüsselteile enthalten.
- Das Paket stellt das Ristretto255-Profil aus RFC 9807 bereit. Wenn die benötigten Sodium-Primitive nicht verfügbar sind, wird P-256 nicht stillschweigend ersetzt.

Die Testsuite prüft Ristretto-OPRF-Vektordaten aus RFC 9497, ausgewählte Ableitungen aus RFC 9807 Anhang C.1.1, die Interoperabilität von Registrierung und Anmeldung, die Zurückweisung falscher Passwörter und die Verarbeitung von fake records. Die Tests sind Protokoll-Smoke- und Regressionstests. Sie ersetzen weder eine unabhängige kryptografische Prüfung noch die vollständige Vektorsuite aus RFC-Anhang C.

## Entwicklung

```bash
composer install
composer cs-check
composer lint
composer test
```

## Lizenz

MIT. Siehe [LICENSE](LICENSE).
