# Latch OPAQUE for PHP

[English](README.md) · [简体中文](README.zh-CN.md) · 日本語 · [한국어](README.ko.md) · [Русский](README.ru.md) · [Deutsch](README.de.md)

これは、[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807) で規定された OPAQUE 拡張パスワード認証鍵交換プロトコルを実装した、フレームワークに依存しない PHP 8.1+ ライブラリです。

RFC 9807 は IRTF CFRG により Informational RFC として公開されました。IETF Standards Track の仕様ではありません。

OPAQUE を使用すると、クライアントはパスワードをサーバーへ送信せずに、そのパスワードを知っていることを証明できます。登録時には、envelope、masking key、導出されたクライアント公開鍵を含む OPAQUE レコードを保存します。ログインでは、Ristretto255 OPRF、マスクされた認証情報レスポンス、3 メッセージの 3DH 交換を使用します。

RFC 9807 では、登録を認証済みかつ機密性のあるチャネル上で実行する必要があります。この SDK はプロトコルメッセージと暗号状態の遷移を実装し、トランスポート、レコードの永続化、レート制限、アカウントポリシーはホストアプリケーションに委ねます。

## 要件

- PHP 8.1 以降
- Ristretto255 をサポートする `ext-sodium`
- Composer

この SDK は PHP の Ristretto255 sodium プリミティブを使用するため、PHP 8.1 以降が必要です。

デフォルトのプロファイルは `ristretto255-SHA512`、HKDF-SHA-512、HMAC-SHA-512、SHA-512、RFC Identity KSF を使用する Ristretto255 3DH です。パスワード強化を行う本番環境では、固定パラメーターを独立してレビューした Argon2id または scrypt の KSF コールバックを注入してください。

## インストール

```bash
composer require latch/opaque
```

## 登録とログイン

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

プロトコルメッセージは PHP 配列で表します。`Latch\Opaque\Protocol\Message` を使用すると、アプリケーションプロトコルで転送できるように、バイナリフィールドを URL-safe base64 で JSON にエンコードできます。保存方式はホストアプリケーションに委ねられています。

[`examples/`](examples/README.md) ディレクトリには、登録とログイン、JSON 転送、カスタム KSF、コンテキストと Identity のバインディング、OPRF、Envelope、HKDF、AKE ヘルパー、エンコーディングユーティリティ、バリデーションエラー、fake record、互換エイリアスを扱う独立したスクリプトがあります。

## アーキテクチャ

クライアントはパスワードと blind の状態を保持します。サーバーは OPRF seed、静的 AKE 鍵、認証情報レコードを保持します。`OPRF\Ristretto255`、`Envelope`、`Protocol\Ake` が、クライアントとサーバーのファサードで使用するプロトコルプリミティブを提供します。

```mermaid
sequenceDiagram
    participant C as クライアント
    participant S as サーバー
    C->>S: RegistrationRequest
    S-->>C: RegistrationResponse
    C->>S: RegistrationRecord
    C->>S: KE1
    S-->>C: KE2
    C->>S: KE3
    S-->>C: セッションキーを受理
```

## KSF の設定

デフォルトのクライアントは、プロトコルテストの移植性を保つため RFC Identity KSF を使用します。登録とログインに使用するクライアントインスタンスには、同じ固定 KSF コールバックを渡すことができます。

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

## セキュリティ特性と運用上の注意

- パスワードと OPRF blind 値はクライアントの状態に保持され、プロトコルメッセージには含まれません。
- 認証情報レスポンスは masking key でマスクされるため、登録済みと未登録の識別子で同じ形状のメッセージが返されます。
- 認証失敗の比較には一定時間比較を使用します。
- `getSessionKey()` は `Server::loginFinish()` が KE3 を受理した後にだけ使用してください。
- `oprf_seed`、サーバーの秘密鍵、認証情報レコードは保護されたストレージに保存してください。レコードや公開鍵シェアを含むプロトコルメッセージをログに記録しないでください。
- このパッケージは RFC 9807 の Ristretto255 プロファイルを提供します。必要な sodium プリミティブが利用できない場合に P-256 へ暗黙に置き換えることはありません。

テストスイートは RFC 9497 Ristretto OPRF ベクトルデータ、RFC 9807 付録 C.1.1 の選択した導出値、登録とログインの相互運用性、誤ったパスワードの拒否、fake-record 処理を検証します。テストはプロトコルのスモークテストと回帰テストです。独立した暗号レビューや RFC 付録 C の完全なベクトルスイートの代わりにはなりません。

## 開発

```bash
composer install
composer cs-check
composer lint
composer test
```

## ライセンス

MIT。[LICENSE](LICENSE) を参照してください。
