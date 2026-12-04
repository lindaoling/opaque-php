# Latch OPAQUE for PHP

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · 한국어 · [Русский](README.ru.md) · [Deutsch](README.de.md)

[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807)에 정의된 OPAQUE 증강형 비밀번호 인증 키 교환 프로토콜을 구현한 프레임워크 독립적인 PHP 8.1+ 라이브러리입니다.

RFC 9807은 IRTF CFRG에서 Informational RFC로 발행되었습니다. IETF Standards Track 사양은 아닙니다.

OPAQUE를 사용하면 클라이언트가 비밀번호를 서버로 보내지 않고도 비밀번호를 알고 있음을 증명할 수 있습니다. 등록 시 서버는 envelope, masking key, 파생된 클라이언트 공개 키가 포함된 OPAQUE 레코드를 저장합니다. 로그인에서는 Ristretto255 OPRF, 마스킹된 자격 증명 응답, 세 메시지 3DH 교환을 사용합니다.

RFC 9807은 인증되고 기밀성이 보장되는 채널에서 등록을 수행하도록 요구합니다. 이 SDK는 프로토콜 메시지와 암호 상태 전이를 구현하며, 전송, 레코드 영속화, 속도 제한, 계정 정책은 호스트 애플리케이션이 담당합니다.

## 요구 사항

- PHP 8.1 이상
- Ristretto255를 지원하는 `ext-sodium`
- Composer

SDK가 PHP의 Ristretto255 sodium 프리미티브를 사용하므로 PHP 8.1 이상이 필요합니다.

기본 프로필은 `ristretto255-SHA512`, HKDF-SHA-512, HMAC-SHA-512, SHA-512 및 RFC Identity KSF를 사용하는 Ristretto255 3DH입니다. 비밀번호 강화가 필요한 운영 환경에서는 고정된 매개변수를 독립적으로 검토한 Argon2id 또는 scrypt KSF 콜백을 주입해야 합니다.

## 설치

```bash
composer require latch/opaque
```

## 등록 및 로그인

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

프로토콜 메시지는 PHP 배열로 표현합니다. `Latch\Opaque\Protocol\Message`는 애플리케이션 프로토콜을 통해 전송할 수 있도록 바이너리 필드를 URL-safe base64로 변환해 JSON으로 인코딩할 수 있습니다. 저장 방식은 호스트 애플리케이션이 결정합니다.

[`examples/`](examples/README.md) 디렉터리에는 등록 및 로그인, JSON 전송, 사용자 지정 KSF, 컨텍스트와 Identity 바인딩, OPRF, Envelope, HKDF, AKE 헬퍼, 인코딩 유틸리티, 검증 오류, fake record, 호환 별칭을 다루는 독립 실행 스크립트가 있습니다.

## 아키텍처

클라이언트는 비밀번호와 blind 상태를 보유합니다. 서버는 OPRF seed, 정적 AKE 키, 자격 증명 레코드를 보유합니다. `OPRF\Ristretto255`, `Envelope`, `Protocol\Ake`가 클라이언트와 서버 파사드에서 사용하는 프로토콜 프리미티브를 제공합니다.

```mermaid
sequenceDiagram
    participant C as 클라이언트
    participant S as 서버
    C->>S: RegistrationRequest
    S-->>C: RegistrationResponse
    C->>S: RegistrationRecord
    C->>S: KE1
    S-->>C: KE2
    C->>S: KE3
    S-->>C: 세션 키 승인
```

## KSF 구성

기본 클라이언트는 프로토콜 테스트의 이식성을 유지하기 위해 RFC Identity KSF를 사용합니다. 등록과 로그인에 사용하는 클라이언트 인스턴스에는 동일한 고정 KSF 콜백을 제공할 수 있습니다.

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

## 보안 속성 및 운영 참고 사항

- 비밀번호와 OPRF blind 값은 클라이언트 상태에만 남으며 프로토콜 메시지에 포함되지 않습니다.
- 자격 증명 응답은 masking key로 마스킹되므로 등록된 식별자와 등록되지 않은 식별자에 동일한 메시지 형태가 반환됩니다.
- 인증 실패는 상수 시간 비교로 확인합니다.
- `Server::loginFinish()`가 KE3를 수락한 뒤에만 `getSessionKey()`를 사용해야 합니다.
- `oprf_seed`, 서버 개인 키, 자격 증명 레코드는 보호된 저장소에 보관하세요. 레코드나 공개 키 공유가 포함된 프로토콜 메시지를 로그로 남기지 마세요.
- 이 패키지는 RFC 9807의 Ristretto255 프로필을 제공합니다. 필요한 sodium 프리미티브를 사용할 수 없을 때 P-256으로 자동 대체하지 않습니다.

테스트 스위트는 RFC 9497 Ristretto OPRF 벡터 데이터, RFC 9807 부록 C.1.1의 선택된 파생값, 등록 및 로그인 상호 운용성, 잘못된 비밀번호 거부, fake-record 처리를 검증합니다. 테스트는 프로토콜 스모크 및 회귀 테스트이며 독립적인 암호 검토나 RFC 부록 C 전체 벡터 스위트를 대신하지 않습니다.

## 개발

```bash
composer install
composer cs-check
composer lint
composer test
```

## 라이선스

MIT. [LICENSE](LICENSE)를 참조하세요.
