<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\OPRF\Ristretto255;
use PHPUnit\Framework\TestCase;

final class Ristretto255Test extends TestCase
{
    /** @dataProvider oprfVectors */
    public function testRfc9497OprfVectors(string $input, string $expectedBlinded, string $expectedEvaluation, string $expectedOutput): void
    {
        $blind = hex2bin('64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706');
        self::assertNotFalse($blind);
        $key = Ristretto255::deriveKey(str_repeat("\xa3", 32), 'test key');
        self::assertSame('5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e', bin2hex($key));
        $blinded = Ristretto255::multiply($blind, Ristretto255::hashToGroup($input));
        self::assertSame($expectedBlinded, bin2hex($blinded));
        $evaluated = Ristretto255::evaluate($blinded, $key);
        self::assertSame($expectedEvaluation, bin2hex($evaluated));
        self::assertSame($expectedOutput, bin2hex(Ristretto255::finalize($input, $blind, $evaluated)));

        $random = Ristretto255::blind($input);
        self::assertSame($expectedOutput, bin2hex(Ristretto255::finalize($input, $random['blind'], Ristretto255::evaluate($random['blinded'], $key))));
    }

    /** @return iterable<string, array{string, string, string, string}> */
    public static function oprfVectors(): iterable
    {
        yield 'RFC 9497 A.1.1.1' => [
            "\0",
            '609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c',
            '7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e',
            '527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6',
        ];
        yield 'RFC 9497 A.1.1.2' => [
            str_repeat('Z', 17),
            'da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418',
            'b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25',
            'f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73',
        ];
    }

    public function testScalarOneUsesTheCanonicalGenerator(): void
    {
        self::assertSame('e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76', bin2hex(Ristretto255::baseMultiply(str_pad("\x01", 32, "\0"))));
    }

    public function testHashToScalarUsesTheOprfDomain(): void
    {
        // RFC 9497 section 4.1 restricts this SHA-512 XMD expansion to one block.
        $input = 'hash-to-scalar';
        $dst = "HashToScalar-OPRFV1-\0-ristretto255-SHA512";
        $dstPrime = $dst . chr(strlen($dst));
        $b0 = hash('sha512', str_repeat("\0", 128) . $input . "\x00\x40\x00" . $dstPrime, true);
        $uniform = hash('sha512', $b0 . "\x01" . $dstPrime, true);

        self::assertSame(sodium_crypto_core_ristretto255_scalar_reduce($uniform), Ristretto255::hashToScalar($input));
    }

    /** @dataProvider invalidPoints */
    public function testEvaluationRejectsInvalidPoints(string $point, string $message): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);
        Ristretto255::evaluate($point, str_pad("\x01", 32, "\0"));
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidPoints(): iterable
    {
        yield 'truncated' => [str_repeat("\xff", 31), 'Invalid Ristretto scalar or point length'];
        yield 'noncanonical' => [str_repeat("\xff", 32), 'Invalid Ristretto point'];
        yield 'identity' => [str_repeat("\0", 32), 'Invalid Ristretto point'];
    }

    /**
     * @dataProvider invalidScalars
     * @param 'base'|'multiply'|'finalize' $operation
     */
    public function testRejectsInvalidScalars(string $operation, string $scalar, string $message): void
    {
        $point = Ristretto255::baseMultiply(str_pad("\x01", 32, "\0"));
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);

        match ($operation) {
            'base' => Ristretto255::baseMultiply($scalar),
            'multiply' => Ristretto255::multiply($scalar, $point),
            'finalize' => Ristretto255::finalize('input', $scalar, $point),
        };
    }

    /** @return iterable<string, array{'base'|'multiply'|'finalize', string, string}> */
    public static function invalidScalars(): iterable
    {
        $short = str_repeat("\0", 31);
        $zero = str_repeat("\0", 32);
        yield 'short base scalar' => ['base', $short, 'Invalid Ristretto scalar length'];
        yield 'zero base scalar' => ['base', $zero, 'Invalid Ristretto scalar'];
        yield 'short multiplication scalar' => ['multiply', $short, 'Invalid Ristretto scalar or point length'];
        yield 'zero multiplication scalar' => ['multiply', $zero, 'Invalid Ristretto point'];
        yield 'short blind' => ['finalize', $short, 'Invalid Ristretto blind scalar length'];
        yield 'zero blind' => ['finalize', $zero, 'Invalid Ristretto blind scalar'];
    }

    /** @dataProvider invalidKeyInputs */
    public function testDeriveKeyRejectsInvalidInput(string $seed, string $info): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Invalid OPRF key derivation input');
        Ristretto255::deriveKey($seed, $info);
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidKeyInputs(): iterable
    {
        yield 'short seed' => [str_repeat("\xa3", 31), 'test key'];
        yield 'oversized info' => [str_repeat("\xa3", 32), str_repeat('i', 65536)];
    }

    public function testBlindRejectsInputThatCannotBeLengthEncoded(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Invalid hash-to-curve input');
        Ristretto255::blind(str_repeat('p', 65536));
    }
}
