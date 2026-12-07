<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Protocol\Message;
use PHPUnit\Framework\TestCase;

final class MessageTest extends TestCase
{
    /** @dataProvider base64Values */
    public function testUsesUnpaddedUrlSafeBase64(string $raw, string $encoded): void
    {
        self::assertSame($encoded, Util::b64($raw));
        self::assertSame($raw, Util::unb64($encoded));
    }

    /** @return iterable<string, array{string, string}> */
    public static function base64Values(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'two padding bytes' => ["\xff", '_w'];
        yield 'one padding byte' => ["\xfb\xff", '-_8'];
        yield 'full block' => ["\xfb\xff\x00", '-_8A'];
    }

    public function testInvalidBase64IsRejected(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Invalid base64 value');
        Util::unb64('not@base64');
    }

    public function testJsonRoundTripPreservesNestedFields(): void
    {
        $message = ['type' => 'KE1', 'username' => 'example/alice', 'auth_request' => ['client_nonce' => 'AA']];
        $json = '{"type":"KE1","username":"example/alice","auth_request":{"client_nonce":"AA"}}';
        self::assertSame($json, Message::encode($message));
        self::assertSame($message, Message::decode($json));
    }

    public function testEncodingRejectsInvalidUtf8(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Unable to encode protocol message');
        Message::encode(['username' => "\xff"]);
    }

    /** @dataProvider invalidJsonMessages */
    public function testRejectsInvalidJson(string $input, string $message): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);
        Message::decode($input);
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidJsonMessages(): iterable
    {
        yield 'syntax' => ['{"type":', 'Invalid protocol message'];
        yield 'excessive nesting' => [str_repeat('{"x":', 33) . '0' . str_repeat('}', 33), 'Invalid protocol message'];
        yield 'scalar' => ['"KE1"', 'Protocol message must be an object'];
        yield 'null' => ['null', 'Protocol message must be an object'];
    }

    public function testStringLengthConstraintsAreInclusiveAndMeasuredInBytes(): void
    {
        self::assertSame("\xc3\xa9", Util::requireString(['username' => "\xc3\xa9"], 'username', 2, 2));
        self::assertSame('', Util::requireString(['username' => ''], 'username', 0));
    }

    /** @dataProvider invalidStringFields */
    public function testRequireStringRejectsInvalidFields(array $input, string $message): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);
        Util::requireString($input, 'username', 1, 3);
    }

    /** @return iterable<string, array{array<string, int|string>, string}> */
    public static function invalidStringFields(): iterable
    {
        yield 'absent' => [[], 'Missing protocol field: username'];
        yield 'wrong type' => [['username' => 42], 'Missing protocol field: username'];
        yield 'empty' => [['username' => ''], 'Invalid protocol field: username'];
        yield 'too long' => [['username' => 'abcd'], 'Invalid protocol field: username'];
    }
}
