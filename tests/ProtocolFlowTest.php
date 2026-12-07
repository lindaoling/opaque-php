<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Client\Client;
use Latch\Opaque\Client\OpaqueClient;
use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Protocol\Message;
use Latch\Opaque\Server\OpaqueServer;
use Latch\Opaque\Server\Server;
use PHPUnit\Framework\TestCase;

final class ProtocolFlowTest extends TestCase
{
    private const USERNAME = 'test-user';
    private const PASSWORD = 'fixture password';

    public function testJsonFlowWithCompatibilityFieldsAndCustomKsf(): void
    {
        $server = new OpaqueServer(null, sodium_crypto_box_keypair(), 'test context', 'test server');
        $stretchInputs = [];
        $stretch = static function (string $output) use (&$stretchInputs): string {
            $stretchInputs[] = $output;
            return hash('sha512', 'test KSF' . $output, true);
        };
        $registrant = new OpaqueClient('test context', 'test server', $stretch);
        $request = $registrant->registerStart(self::USERNAME, self::PASSWORD);
        unset($request['username'], $request['blinded_message']);
        $response = $server->registerRespond(Message::encode($request));
        unset($response['evaluated_message']);
        $upload = $registrant->registerFinish(Message::encode($response));
        unset($upload['username']);
        $server->register(Message::encode($upload));

        $client = new OpaqueClient('test context', 'test server', $stretch);
        $ke1 = $client->loginStart(self::USERNAME, self::PASSWORD);
        unset($ke1['username'], $ke1['blinded_message']);
        $ke2 = $server->loginRespond(Message::encode($ke1));
        $ke2['evaluated'] = $ke2['evaluated_message'];
        $ke2['server_public_key'] = Util::b64($server->getPublicKey());
        unset($ke2['evaluated_message']);
        $ke3 = $client->loginFinish(Message::encode($ke2));
        unset($ke3['client_mac']);

        self::assertSame(['type' => 'login_complete', 'request_id' => $ke1['request_id']], $server->loginFinish(Message::encode($ke3)));
        self::assertSame(64, strlen($client->completeLogin()));
        self::assertSame($client->completeLogin(), $server->getSessionKey());
        self::assertSame($registrant->getExportKey(), $client->getExportKey());
        self::assertCount(2, $stretchInputs);
        self::assertSame(64, strlen($stretchInputs[0]));
        self::assertSame($stretchInputs[0], $stretchInputs[1]);
    }

    public function testConcurrentLoginsKeepTheirOwnSessionKeys(): void
    {
        $server = new Server();
        $client = new Client();
        self::enroll($server, $client);
        $firstKe1 = $client->loginStart(self::USERNAME, self::PASSWORD);
        $secondKe1 = $client->loginStart(self::USERNAME, self::PASSWORD);
        $firstKe2 = $server->loginRespond($firstKe1);
        $secondKe2 = $server->loginRespond($secondKe1);
        self::assertNotSame($firstKe1['request_id'], $secondKe1['request_id']);
        self::assertNull($server->getSessionKey());

        $server->loginFinish($client->loginFinish($secondKe2));
        $secondKey = $client->completeLogin();
        self::assertSame($secondKey, $server->getSessionKey());
        $server->loginFinish($client->loginFinish($firstKe2));
        self::assertSame($client->completeLogin(), $server->getSessionKey());
        self::assertNotSame($secondKey, $client->completeLogin());
    }

    public function testTamperedClientMacDoesNotAuthenticateAndConsumesPendingState(): void
    {
        $server = new Server();
        $client = new Client();
        self::enroll($server, $client);
        $ke3 = $client->loginFinish($server->loginRespond($client->loginStart(self::USERNAME, self::PASSWORD)));
        self::assertNull($server->getSessionKey());
        $tampered = $ke3;
        $mac = Util::unb64($tampered['client_mac']);
        $mac[0] = $mac[0] ^ "\x01";
        $tampered['client_mac'] = Util::b64($mac);

        try {
            $server->loginFinish($tampered);
            self::fail('A tampered client MAC must be rejected');
        } catch (ProtocolException $exception) {
            self::assertSame('Client authentication failed', $exception->getMessage());
            self::assertNull($server->getSessionKey());
        }

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Unknown login state');
        $server->loginFinish($ke3);
    }

    /** @dataProvider changedLoginBindings */
    public function testLoginRejectsMismatchedBindings(string $context, ?string $serverIdentity, bool $changeAdvertisedKey, string $message): void
    {
        $server = new Server(null, null, 'context', 'server identity');
        self::enroll($server, new Client('context', 'server identity'));
        $client = new Client($context, $serverIdentity);
        $ke2 = $server->loginRespond($client->loginStart(self::USERNAME, self::PASSWORD));
        if ($changeAdvertisedKey) {
            $otherPublicKey = $server->getPublicKey();
            $otherPublicKey[0] = $otherPublicKey[0] ^ "\x01";
            $ke2['server_public_key'] = Util::b64($otherPublicKey);
        }

        try {
            $client->loginFinish($ke2);
            self::fail('A login with mismatched bindings must be rejected');
        } catch (ProtocolException $exception) {
            self::assertSame($message, $exception->getMessage());
            self::assertNull($client->getSessionKey());
            self::assertNull($client->getExportKey());
            self::assertNull($server->getSessionKey());
        }
    }

    /** @return iterable<string, array{string, ?string, bool, string}> */
    public static function changedLoginBindings(): iterable
    {
        yield 'context' => ['other context', 'server identity', false, 'Server authentication failed'];
        yield 'server identity' => ['context', 'other identity', false, 'OPAQUE envelope recovery failed'];
        yield 'advertised server key' => ['context', 'server identity', true, 'Invalid credential response'];
    }

    /**
     * @dataProvider replayedLogins
     * @param 'KE2'|'KE3' $stage
     */
    public function testSuccessfulLoginCannotBeReplayed(string $stage): void
    {
        $server = new Server();
        $client = new Client();
        self::enroll($server, $client);
        $ke2 = $server->loginRespond($client->loginStart(self::USERNAME, self::PASSWORD));
        $ke3 = $client->loginFinish($ke2);
        $server->loginFinish($ke3);

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Unknown login state');
        match ($stage) {
            'KE2' => $client->loginFinish($ke2),
            'KE3' => $server->loginFinish($ke3),
        };
    }

    /** @return iterable<string, array{'KE2'|'KE3'}> */
    public static function replayedLogins(): iterable
    {
        yield 'client rejects KE2 replay' => ['KE2'];
        yield 'server rejects KE3 replay' => ['KE3'];
    }

    public function testRegistrationResponseCannotBeReused(): void
    {
        $client = new Client();
        $server = new Server();
        $response = $server->registerRespond($client->registerStart(self::USERNAME, self::PASSWORD));
        $client->registerFinish($response);

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Unknown registration state');
        $client->registerFinish($response);
    }

    public function testCompleteLoginRejectsUnfinishedLogin(): void
    {
        $client = new Client();
        $client->loginStart(self::USERNAME, self::PASSWORD);
        self::assertNull($client->getSessionKey());

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Login has not completed');
        $client->completeLogin();
    }

    private static function enroll(Server $server, Client $client): void
    {
        $request = $client->registerStart(self::USERNAME, self::PASSWORD);
        $server->register($client->registerFinish($server->registerRespond($request)));
    }
}
