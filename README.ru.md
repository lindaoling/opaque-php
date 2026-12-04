# Latch OPAQUE for PHP

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · Русский · [Deutsch](README.de.md)

Независимая от фреймворков реализация для PHP 8.1+ протокола OPAQUE — усиленного протокола обмена ключами с аутентификацией по паролю, описанного в [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807).

RFC 9807 опубликован IRTF CFRG как Informational RFC. Это не спецификация IETF Standards Track.

OPAQUE позволяет клиенту доказать знание пароля, не отправляя сам пароль серверу. При регистрации сохраняется запись OPAQUE, содержащая envelope, masking key и производный открытый ключ клиента. Для входа используются OPRF Ristretto255, замаскированный ответ с учетными данными и трехсообщенческий обмен 3DH.

RFC 9807 требует выполнять регистрацию по аутентифицированному каналу с обеспеченной конфиденциальностью. SDK реализует сообщения протокола и переходы криптографического состояния, а транспорт, хранение записей, ограничение частоты запросов и политику учетных записей оставляет хост-приложению.

## Требования

- PHP 8.1 или новее
- `ext-sodium` с поддержкой Ristretto255
- Composer

Требуется PHP 8.1 или новее, поскольку SDK использует примитивы Ristretto255 sodium из PHP.

Профиль по умолчанию использует `ristretto255-SHA512`, HKDF-SHA-512, HMAC-SHA-512, SHA-512 и 3DH Ristretto255 с RFC Identity KSF. Для промышленного усиления паролей следует передать callback KSF для Argon2id или scrypt с фиксированными и независимо проверенными параметрами.

## Установка

```bash
composer require latch/opaque
```

## Регистрация и вход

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

Сообщения протокола представлены массивами PHP. `Latch\Opaque\Protocol\Message` может кодировать их в JSON, используя URL-safe base64 для бинарных полей, чтобы передавать их через прикладной протокол. Способ хранения остается ответственностью хост-приложения.

В каталоге [`examples/`](examples/README.md) находятся автономные скрипты для регистрации и входа, передачи JSON, пользовательских KSF, привязки контекста и идентичности, OPRF, Envelope, HKDF, вспомогательных функций AKE, утилит кодирования, ошибок валидации, fake record и совместимых псевдонимов.

## Архитектура

Клиент хранит пароль и состояние blind. Сервер хранит seed OPRF, статический ключ AKE и записи учетных данных. `OPRF\Ristretto255`, `Envelope` и `Protocol\Ake` содержат примитивы протокола, используемые фасадами клиента и сервера.

```mermaid
sequenceDiagram
    participant C as Клиент
    participant S as Сервер
    C->>S: RegistrationRequest
    S-->>C: RegistrationResponse
    C->>S: RegistrationRecord
    C->>S: KE1
    S-->>C: KE2
    C->>S: KE3
    S-->>C: Сессионный ключ принят
```

## Настройка KSF

Клиент по умолчанию использует RFC Identity KSF, чтобы сохранить переносимость тестов протокола. Экземплярам клиента, используемым для регистрации и входа, можно передать один и тот же фиксированный callback KSF.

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

## Свойства безопасности и эксплуатационные замечания

- Пароли и значения blind OPRF остаются в состоянии клиента и не включаются в сообщения протокола.
- Ответы с учетными данными маскируются с помощью masking key, поэтому для зарегистрированных и незарегистрированных идентификаторов используется одинаковая форма сообщения.
- Ошибки аутентификации проверяются сравнениями за постоянное время.
- `getSessionKey()` следует использовать только после того, как `Server::loginFinish()` принял KE3.
- Храните `oprf_seed`, закрытый ключ сервера и записи учетных данных в защищенном хранилище. Не записывайте в журнал сообщения протокола, содержащие записи или части открытых ключей.
- Пакет предоставляет профиль Ristretto255 из RFC 9807. При недоступности требуемых примитивов sodium P-256 не подставляется молча.

Набор тестов проверяет данные векторов Ristretto OPRF из RFC 9497, выбранные производные значения из приложения C.1.1 RFC 9807, совместимость регистрации и входа, отклонение неверного пароля и обработку fake record. Тесты являются дымовыми и регрессионными тестами протокола. Они не заменяют независимый криптографический аудит или полный набор векторов из приложения C RFC.

## Разработка

```bash
composer install
composer cs-check
composer lint
composer test
```

## Лицензия

MIT. См. [LICENSE](LICENSE).
