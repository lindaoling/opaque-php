# Latch OPAQUE PHP SDK

这是一个与框架无关的 PHP 8.1+ OPAQUE 增强型密码认证密钥交换协议实现，目标规范为 [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807)。

RFC 9807 由 IRTF CFRG 以 Informational RFC 发布，不属于 IETF Standards Track 标准。

[English](README.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · [Deutsch](README.de.md)

OPAQUE 让客户端在不向服务器发送密码的情况下证明密码知识。注册阶段服务器保存 envelope、masking key 和客户端派生公钥。登录阶段使用 Ristretto255 OPRF、遮蔽凭据响应和三消息 3DH 完成双向认证。

RFC 9807 要求注册阶段使用经过认证且具备机密性的通道。SDK 负责协议消息和密码学状态转换，传输、凭据持久化、限速和账户策略由宿主应用负责。

## 环境要求

- PHP 8.1 或更高版本
- 支持 Ristretto255 的 `ext-sodium`
- Composer

由于 SDK 使用 PHP 的 Ristretto255 sodium 原语，协议运行需要 PHP 8.1 或更高版本。

默认密码学配置是 `ristretto255-SHA512`、HKDF-SHA-512、HMAC-SHA-512、SHA-512 和 Ristretto255 3DH，并使用 RFC Identity KSF。生产部署应注入经过固定参数审查的 Argon2id 或 scrypt KSF 回调。

## 安装

```bash
composer require latch/opaque
```

## 注册与登录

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

协议消息使用 PHP 数组表示。`Latch\Opaque\Protocol\Message` 可以把消息编码成 JSON，并对二进制字段使用 URL-safe base64。凭据记录的持久化由宿主应用负责。

[`examples/`](examples/README.md) 目录提供独立脚本，覆盖注册登录、JSON 传输、自定义 KSF、上下文与身份绑定、OPRF、Envelope、HKDF、AKE 辅助函数、编码工具、错误处理、fake record 和兼容别名。

## 架构

客户端持有密码和 blind 状态。服务器持有 OPRF seed、静态 AKE 密钥和凭据记录。`OPRF\Ristretto255`、`Envelope` 和 `Protocol\Ake` 提供客户端与服务器门面的协议基础能力。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as 服务器
    C->>S: RegistrationRequest
    S-->>C: RegistrationResponse
    C->>S: RegistrationRecord
    C->>S: KE1
    S-->>C: KE2
    C->>S: KE3
    S-->>C: 接受会话密钥
```

## KSF 配置

默认客户端使用 RFC Identity KSF 以保持协议测试的可移植性。注册和登录使用的客户端实例必须使用相同的 KSF 参数。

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

## 安全说明

- 密码和 OPRF blind 只保留在客户端状态中，不进入协议消息。
- 凭据响应使用 masking key 遮蔽，已注册和未注册标识符返回相同消息形状。
- 认证比较使用常量时间比较。
- 只有 `Server::loginFinish()` 接受 KE3 后才能使用 `getSessionKey()`。
- `oprf_seed`、服务器私钥和凭据记录必须安全保存，避免记录包含凭据的协议消息。
- 当前 SDK 提供 RFC 9807 的 Ristretto255 配置。缺少所需 sodium 原语时不会静默替换成 P-256。

测试覆盖 RFC 9497 Ristretto OPRF 向量、RFC 9807 附录 C.1.1 的部分派生值、注册和登录互操作、错误密码拒绝以及 fake record 路径。测试用于协议冒烟和回归验证，不能替代独立密码学审计或 RFC 附录 C 的完整测试向量套件。

## 开发

```bash
composer install
composer cs-check
composer lint
composer test
```

## 许可证

MIT，详见 [LICENSE](LICENSE)。
