<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\OPRF\Ristretto255;
use Latch\Opaque\Protocol\Ake;
use PHPUnit\Framework\TestCase;

final class AkeTest extends TestCase
{
    /** RFC 9807 Appendix C.1.2, Ristretto255 with explicit identities. */
    public function testTranscriptAndKeyScheduleMatchRfc9807(): void
    {
        $ke1 = self::hex(
            'c4dedb0ba6ed5d965d6f250fbe554cd45cba5dfcce3ce836e4aee778aa3cd44d'
            . 'da7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc'
            . '6e29bee50701498605b2c085d7b241ca15ba5c32027dd21ba420b94ce60da326',
        );
        $credentialResponse = self::hex(
            '7e308140890bcde30cbcea28b01ea1ecfbd077cff62c4def8efa075aabcbb471'
            . '38fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6d'
            . 'd6ec60bcdb26dc455ddf3e718f1020490c192d70dfc7e403981179d8073d1146'
            . 'a4f9aa1ced4e4cd984c657eb3b54ced3848326f70331953d91b02535af44d9fe'
            . 'a502150b67fe36795dd8914f164e49f81c7688a38928372134b7dccd50e09f8f'
            . 'ed9518b7b2f94835b3c4fe4c8475e7513f20eb97ff0568a39caee3fd6251876f',
        );
        $serverNonce = self::hex('71cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1');
        $serverShare = self::hex('c4f62198a9d6fa9170c42c3c71f1971b29eb1d5d0bd733e40816c91f7912cc4a');
        $serverPublic = self::hex('b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78');
        $clientEphemeral = Ristretto255::deriveKey(
            self::hex('82850a697b42a505f5b68fcdafce8c31f0af2b581f063cf1091933541936304b'),
            'OPAQUE-DeriveDiffieHellmanKeyPair',
        );
        self::assertSame(substr($ke1, 64), Ristretto255::baseMultiply($clientEphemeral));

        $passwordKey = self::hex('aac48c25ab036e30750839d31d6e73007344cb1155289fb7d329beb932e9adeea73d5d5c22a0ce1952f8aba6d66007615cd1698d4ac85ef1fcf150031d1435d9');
        $envelope = self::hex('ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec1ac902dc5589e9a5f0de56ad685ea8486210ef41449cd4d8712828913c5d2b680b2b3af4a26c765cff329bfb66d38ecf1d6cfa9e7a73c222c6efe0d9520f7d7c');
        $credentials = Envelope::recover($passwordKey, $serverPublic, $envelope, 'bob', 'alice');
        $ikm = Ristretto255::multiply($clientEphemeral, $serverShare)
            . Ristretto255::multiply($clientEphemeral, $serverPublic)
            . Ristretto255::multiply($credentials['client_private'], $serverShare);

        $preamble = Ake::preamble('OPAQUE-POC', 'alice', $ke1, 'bob', $credentialResponse, $serverNonce, $serverShare);
        $keys = Ake::deriveKeys($ikm, $preamble);
        self::assertSame('dad66bb9251073d17a13f8e5500f36e5998e3cde520ca0738e7085af62fd97812eb79a745c94d0bf8a6ac17f980cf435504cf64041eeb6bb237796d2c7f81e9a', bin2hex($keys['km2']));
        self::assertSame('f816fe2914f7c5b29852385615d7c7f31ac122adf202d7ccd497606d7aabd48930323d1d02b1cc9ecd456c4de6f46c7950becb18bffd921dd5876381b5486ffe', bin2hex($keys['km3']));
        self::assertSame('ae7951123ab5befc27e62e63f52cf472d6236cb386c968cc47b7e34f866aa4bc7638356a73cfce92becf39d6a7d32a1861f12130e824241fe6cab34fbd471a57', bin2hex($keys['session_key']));

        $serverMac = hash_hmac('sha512', hash('sha512', $preamble, true), $keys['km2'], true);
        self::assertSame('292371e7809a9031743e943fb3b56f51de903552fc91fba4e7419029951c3970b2e2f0a9dea218d22e9e4e0000855bb6421aa3610d6fc0f4033a6517030d4341', bin2hex($serverMac));
        $clientMac = hash_hmac('sha512', hash('sha512', $preamble . $serverMac, true), $keys['km3'], true);
        self::assertSame('7a026de1d6126905736c3f6d92463a08d209833eb793e46d0f7f15b3e0f62c7643763c02bbc6b8d3d15b63250cae98171e9260f1ffa789750f534ac11a0176d5', bin2hex($clientMac));
    }

    /** @dataProvider oversizedTranscriptFields */
    public function testPreambleRejectsOversizedContextAndIdentities(string $context, string $clientIdentity, string $serverIdentity): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('OPAQUE identity or context is too long');
        Ake::preamble($context, $clientIdentity, '', $serverIdentity, '', '', '');
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function oversizedTranscriptFields(): iterable
    {
        $long = str_repeat('a', 65536);
        yield 'context' => [$long, '', ''];
        yield 'client identity' => ['', $long, ''];
        yield 'server identity' => ['', '', $long];
    }

    public function testXorMatchesBinaryVector(): void
    {
        self::assertSame("\xff\x5a\x00", Ake::xor("\x00\xff\xa5", "\xff\xa5\xa5"));
        self::assertSame('', Ake::xor('', ''));
    }

    public function testXorRejectsUnequalLengths(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Cannot XOR values of different lengths');
        Ake::xor("\x00", "\x00\x00");
    }

    private static function hex(string $input): string
    {
        $decoded = hex2bin($input);
        self::assertNotFalse($decoded);
        return $decoded;
    }
}
