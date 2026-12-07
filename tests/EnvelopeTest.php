<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\OPRF\Ristretto255;
use PHPUnit\Framework\TestCase;

final class EnvelopeTest extends TestCase
{
    private const SERVER_KEY = 'e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76';

    public function testStoreAndRecoverWithDefaultIdentities(): void
    {
        $key = str_repeat("\x42", 64);
        $serverPublic = self::serverKey();
        $record = Envelope::store($key, $serverPublic);
        $recovered = Envelope::recover($key, $serverPublic, $record['envelope']);
        $explicit = Envelope::recover($key, $serverPublic, $record['envelope'], $serverPublic, $record['client_public']);

        self::assertSame(96, strlen($record['envelope']));
        self::assertSame(64, strlen($record['masking_key']));
        self::assertSame(64, strlen($record['export_key']));
        self::assertSame($record['export_key'], $recovered['export_key']);
        self::assertSame($record['client_private'], $recovered['client_private']);
        self::assertSame($record['client_public'], $recovered['client_public']);
        self::assertSame($record['client_public'], Ristretto255::baseMultiply($recovered['client_private']));
        self::assertSame($recovered, $explicit);
    }

    /** @dataProvider recoveryFailures */
    public function testRejectsChangedCredentials(string $change, string $message): void
    {
        $key = str_repeat("\x42", 64);
        $serverPublic = self::serverKey();
        $serverIdentity = 'bob';
        $clientIdentity = 'alice';
        $envelope = Envelope::store($key, $serverPublic, $serverIdentity, $clientIdentity)['envelope'];

        switch ($change) {
            case 'nonce':
                $envelope[0] = $envelope[0] ^ "\x01";
                break;
            case 'tag':
                $envelope[Envelope::NONCE_BYTES] = $envelope[Envelope::NONCE_BYTES] ^ "\x01";
                break;
            case 'length':
                $envelope = substr($envelope, 1);
                break;
            case 'password':
                $key = str_repeat("\x43", 64);
                break;
            case 'server key':
                $serverPublic = Ristretto255::baseMultiply(str_pad("\x02", 32, "\0"));
                break;
            case 'server identity':
                $serverIdentity = 'carol';
                break;
            case 'client identity':
                $clientIdentity = 'mallory';
                break;
        }

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);
        Envelope::recover($key, $serverPublic, $envelope, $serverIdentity, $clientIdentity);
    }

    /** @return iterable<string, array{string, string}> */
    public static function recoveryFailures(): iterable
    {
        foreach (['nonce', 'tag', 'password', 'server key', 'server identity', 'client identity'] as $change) {
            yield $change => [$change, 'OPAQUE envelope recovery failed'];
        }
        yield 'truncated envelope' => ['length', 'Invalid OPAQUE envelope length'];
    }

    /** @dataProvider oversizedIdentities */
    public function testStoreRejectsOversizedIdentities(string $serverIdentity, string $clientIdentity): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('OPAQUE identity is too long');
        Envelope::store(str_repeat("\x42", 64), self::serverKey(), $serverIdentity, $clientIdentity);
    }

    /** @return iterable<string, array{string, string}> */
    public static function oversizedIdentities(): iterable
    {
        $oversized = str_repeat('i', 65536);
        yield 'server identity' => [$oversized, 'alice'];
        yield 'client identity' => ['bob', $oversized];
    }

    private static function serverKey(): string
    {
        $decoded = hex2bin(self::SERVER_KEY);
        self::assertNotFalse($decoded);
        return $decoded;
    }
}
