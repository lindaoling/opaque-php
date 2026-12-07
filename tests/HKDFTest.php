<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Exception\OpaqueException;
use PHPUnit\Framework\TestCase;

final class HKDFTest extends TestCase
{
    /** @dataProvider derivationInputs */
    public function testDeriveMatchesPhpHashExtension(string $salt, string $info, int $length): void
    {
        $ikm = "\x00\x01input key material\xff";

        self::assertSame(hash_hkdf('sha512', $ikm, $length, $info, $salt), HKDF::derive($ikm, $info, $length, $salt));
    }

    /** @return iterable<string, array{string, string, int}> */
    public static function derivationInputs(): iterable
    {
        yield 'default salt and partial block' => ['', '', 42];
        yield 'explicit salt and two blocks' => ["\0salt", "\0info", 65];
        yield 'maximum counter value' => ['salt', 'info', 255 * 64];
    }

    public function testExpandSupportsAnEmptyOutput(): void
    {
        self::assertSame('', HKDF::expand(HKDF::extract('input'), 'info', 0));
    }

    /** @dataProvider invalidLengths */
    public function testExpandRejectsInvalidLength(int $length): void
    {
        $this->expectException(OpaqueException::class);
        $this->expectExceptionMessage('HKDF output length is invalid');
        HKDF::expand(HKDF::extract('input'), 'info', $length);
    }

    /** @return iterable<string, array{int}> */
    public static function invalidLengths(): iterable
    {
        yield 'negative' => [-1];
        yield 'counter overflow' => [255 * 64 + 1];
    }

    public function testExpandLabelSerializesTheOpaquePrefixAndBinaryContext(): void
    {
        $secret = str_repeat("\x42", 64);
        $info = "\x00\x20\x11OPAQUE-SessionKey\x02\x00\xff";
        $expected = substr(hash_hmac('sha512', $info . "\x01", $secret, true), 0, 32);

        self::assertSame($expected, HKDF::expandLabel($secret, 'SessionKey', "\0\xff", 32));
    }

    /** @dataProvider oversizedLabelParameters */
    public function testExpandLabelRejectsParametersThatCannotBeEncoded(string $label, string $context, int $length): void
    {
        $this->expectException(OpaqueException::class);
        $this->expectExceptionMessage('Invalid HKDF label parameters');
        HKDF::expandLabel(str_repeat("\x42", 64), $label, $context, $length);
    }

    /** @return iterable<string, array{string, string, int}> */
    public static function oversizedLabelParameters(): iterable
    {
        yield 'prefixed label' => [str_repeat('l', 249), '', 32];
        yield 'context' => ['SessionKey', str_repeat('c', 256), 32];
        yield 'serialized length' => ['SessionKey', '', 65536];
    }
}
