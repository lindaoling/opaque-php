<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Client\Client;
use Latch\Opaque\Crypto\HKDF;
use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Server\Server;
use Latch\Opaque\OPRF\Ristretto255;
use PHPUnit\Framework\TestCase;

final class SmokeTest extends TestCase
{
    private static function hex(string $value): string
    {
        $decoded = hex2bin($value);
        self::assertNotFalse($decoded);
        return $decoded;
    }

    public function testRistrettoOprfPrimitiveRoundTrip(): void
    {
        $blindState = Ristretto255::blind('password');
        $key = Ristretto255::deriveKey(str_repeat("\x01", 32), 'test');
        $evaluated = Ristretto255::evaluate($blindState['blinded'], $key);
        $output = Ristretto255::finalize('password', $blindState['blind'], $evaluated);

        self::assertSame(32, strlen($blindState['blinded']));
        self::assertSame(64, strlen($output));
        self::assertSame($key, Ristretto255::deriveKey(str_repeat("\x01", 32), 'test'));
    }

    /** RFC 9497 Appendix A.1.1.1, ristretto255-SHA512 modeOPRF. */
    public function testRfc9497RistrettoVectorOne(): void
    {
        $blind = self::hex('64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706');
        $evaluated = self::hex('7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e');
        $expectedBlinded = '609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c';
        $expectedOutput = '527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6';

        self::assertSame($expectedBlinded, bin2hex(Ristretto255::multiply($blind, Ristretto255::hashToGroup("\0"))));
        self::assertSame($expectedOutput, bin2hex(Ristretto255::finalize("\0", $blind, $evaluated)));
    }

    /** RFC 9807 Appendix C.1.1 Ristretto key derivation values. */
    public function testRfc9807RistrettoDerivationValues(): void
    {
        $password = 'CorrectHorseBatteryStaple';
        $registrationBlind = self::hex('76cfbfe758db884bebb33582331ba9f159720ca8784a2a070a265d9c2d6abe01');
        self::assertSame(
            '5059ff249eb1551b7ce4991f3336205bde44a105a032e747d21bf382e75f7a71',
            bin2hex(Ristretto255::multiply($registrationBlind, Ristretto255::hashToGroup($password))),
        );
        $evaluated = self::hex('7408a268083e03abc7097fc05b587834539065e86fb0c7b6342fcf5e01e5b019');
        $oprfOutput = Ristretto255::finalize($password, $registrationBlind, $evaluated);
        $randomizedPassword = HKDF::extract($oprfOutput . $oprfOutput, '');
        self::assertSame(
            'aac48c25ab036e30750839d31d6e73007344cb1155289fb7d329beb932e9adeea73d5d5c22a0ce1952f8aba6d66007615cd1698d4ac85ef1fcf150031d1435d9',
            bin2hex($randomizedPassword),
        );

        $serverPublic = self::hex('b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78');
        $envelope = self::hex('ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec1ac902dc5589e9a5f0de56ad685ea8486210ef41449cd4d8712828913c5d2b680b2b3af4a26c765cff329bfb66d38ecf1d6cfa9e7a73c222c6efe0d9520f7d7c');
        $recovered = Envelope::recover($randomizedPassword, $serverPublic, $envelope, 'bob', 'alice');
        self::assertSame('76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c3675', bin2hex($recovered['client_public']));
        self::assertSame('1ef15b4fa99e8a852412450ab78713aad30d21fa6966c9b8c9fb3262a970dc62950d4dd4ed62598229b1b72794fc0335199d9f7fcc6eaedde92cc04870e63f16', bin2hex($recovered['export_key']));

        $oprfSeed = self::hex('f433d0227b0b9dd54f7c4422b600e764e47fb503f1f9a0f0a47c6606b054a7fdc65347f1a08f277e22358bbabe26f823fca82c7848e9a75661f4ec5d5c1989ef');
        $oprfSeedForIdentifier = HKDF::expand($oprfSeed, '1234OprfKey', 32);
        self::assertSame(
            '5d4c6a8b7c7138182afb4345d1fae6a9f18a1744afbcc3854f8f5a2b4b4c6d05',
            bin2hex(Ristretto255::deriveKey($oprfSeedForIdentifier, 'OPAQUE-DeriveKeyPair')),
        );

        $server = new Server(
            $oprfSeed,
            self::hex('47451a85372f8b3537e249d7b54188091fb18edde78094b43e2ba42b5eb89f0d'),
            'OPAQUE-POC',
            'bob',
        );
        self::assertSame(
            'b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78',
            bin2hex($server->getPublicKey()),
        );
    }

    public function testRegistrationAndMutualAuthentication(): void
    {
        $server = new Server();
        $client = new Client();

        $registrationRequest = $client->registerStart('alice', 'correct horse battery staple');
        $registrationResponse = $server->registerRespond($registrationRequest);
        $server->register($client->registerFinish($registrationResponse));
        $registrationExportKey = $client->getExportKey();

        $ke1 = $client->loginStart('alice', 'correct horse battery staple');
        $ke2 = $server->loginRespond($ke1);
        $ke3 = $client->loginFinish($ke2);
        $server->loginFinish($ke3);

        self::assertSame($client->getSessionKey(), $server->getSessionKey());
        self::assertSame($registrationExportKey, $client->getExportKey());
        self::assertNotSame('', (string) $client->getSessionKey());
    }

    public function testWrongPasswordFailsBeforeSessionKeyIsAccepted(): void
    {
        $server = new Server();
        $client = new Client();
        $server->register($client->registerFinish($server->registerRespond($client->registerStart('alice', 'secret'))));

        $wrongClient = new Client();
        $ke1 = $wrongClient->loginStart('alice', 'wrong');
        $ke2 = $server->loginRespond($ke1);

        $this->expectException(ProtocolException::class);
        $wrongClient->loginFinish($ke2);
    }

    public function testTamperedServerMacIsRejected(): void
    {
        $server = new Server();
        $client = new Client();
        $server->register($client->registerFinish($server->registerRespond($client->registerStart('alice', 'secret'))));

        $ke2 = $server->loginRespond($client->loginStart('alice', 'secret'));
        $serverMac = Util::unb64($ke2['server_mac']);
        $serverMac[0] = chr(ord($serverMac[0]) ^ 1);
        $ke2['server_mac'] = Util::b64($serverMac);

        $this->expectException(ProtocolException::class);
        $client->loginFinish($ke2);
    }

    public function testUnknownUserGetsAProtocolShapedFakeResponse(): void
    {
        $server = new Server();
        $client = new Client();

        $ke2 = $server->loginRespond($client->loginStart('nobody', 'secret'));

        self::assertSame('KE2', $ke2['type']);
        self::assertArrayHasKey('masking_nonce', $ke2);
        self::assertArrayHasKey('masked_response', $ke2);
        $this->expectException(ProtocolException::class);
        $client->loginFinish($ke2);
    }
}
