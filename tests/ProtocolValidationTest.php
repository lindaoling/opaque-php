<?php

declare(strict_types=1);

namespace Latch\Opaque\Tests;

use Latch\Opaque\Client\Client;
use Latch\Opaque\Crypto\Util;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Server\Server;
use PHPUnit\Framework\TestCase;

final class ProtocolValidationTest extends TestCase
{
    /** @dataProvider invalidCredentials */
    public function testStartRejectsInvalidCredentials(string $username, string $password, bool $registration): void
    {
        $client = new Client();
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('Username and password are required');
        if ($registration) {
            $client->registerStart($username, $password);
        } else {
            $client->loginStart($username, $password);
        }
    }

    /** @return iterable<string, array{string, string, bool}> */
    public static function invalidCredentials(): iterable
    {
        yield 'empty registration username' => ['', 'fixture password', true];
        yield 'empty login password' => ['test-user', '', false];
        yield 'oversized username' => [str_repeat('u', 65536), 'fixture password', true];
    }

    /** @dataProvider invalidServerParameters */
    public function testRejectsInvalidServerParameters(?string $seed, ?string $privateKey, string $exception): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($exception);
        new Server($seed, $privateKey);
    }

    /** @return iterable<string, array{?string, ?string, string}> */
    public static function invalidServerParameters(): iterable
    {
        yield 'short OPRF seed' => [str_repeat("\x01", 31), null, 'OPRF seed must contain at least 32 bytes'];
        yield 'short private key' => [null, str_repeat("\x01", 31), 'Server private key must be 32-byte Ristretto scalar'];
        yield 'zero private key' => [null, str_repeat("\0", 32), 'Server private key must be non-zero'];
    }

    /**
     * @dataProvider invalidKsfOutputs
     * @param callable(string): (string|int) $stretch
     */
    public function testRegistrationRejectsInvalidKsfOutput(callable $stretch): void
    {
        $server = new Server();
        $client = new Client(stretch: $stretch);
        $response = $server->registerRespond($client->registerStart('test-user', 'fixture password'));

        try {
            $client->registerFinish($response);
            self::fail('An invalid KSF result must be rejected');
        } catch (ProtocolException $exception) {
            self::assertSame('Password stretcher returned invalid output', $exception->getMessage());
            self::assertNull($client->getExportKey());
        }
    }

    /** @return iterable<string, array{callable(string): (string|int)}> */
    public static function invalidKsfOutputs(): iterable
    {
        yield 'empty output' => [static fn(string $value): string => ''];
        yield 'wrong type' => [static fn(string $value): int => 0];
    }

    /**
     * @dataProvider malformedMessages
     * @param 'registration request'|'registration response'|'registration upload'|'KE1'|'KE2'|'KE3' $stage
     * @param array<string, string|null> $changes
     */
    public function testRejectsMalformedMessages(string $stage, array $changes, string $exception): void
    {
        $server = new Server();
        $client = new Client();
        $request = $client->registerStart('test-user', 'fixture password');
        $response = $server->registerRespond($request);
        $message = match ($stage) {
            'registration request' => $request,
            'registration response' => $response,
            'registration upload' => $client->registerFinish($response),
            'KE1', 'KE2', 'KE3' => self::loginMessage($stage, $server, $client, $response),
        };
        foreach ($changes as $field => $value) {
            if ($value === null) {
                unset($message[$field]);
            } else {
                $message[$field] = $value;
            }
        }

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($exception);
        match ($stage) {
            'registration request' => $server->registerRespond($message),
            'registration response' => $client->registerFinish($message),
            'registration upload' => $server->register($message),
            'KE1' => $server->loginRespond($message),
            'KE2' => $client->loginFinish($message),
            'KE3' => $server->loginFinish($message),
        };
    }

    /** @return iterable<string, array{'registration request'|'registration response'|'registration upload'|'KE1'|'KE2'|'KE3', array<string, string|null>, string}> */
    public static function malformedMessages(): iterable
    {
        yield 'unidentified request' => ['registration request', ['username' => null, 'credential_identifier' => null], 'Missing protocol field: credential_identifier'];
        yield 'blinded message missing' => ['registration request', ['blinded_message' => null, 'blinded' => null], 'Missing protocol field: blinded_message'];
        yield 'blinded message wrong length' => ['registration request', ['blinded_message' => 'AA'], 'Invalid protocol field: blinded_message'];
        yield 'blinded message identity element' => ['registration request', ['blinded_message' => Util::b64(str_repeat("\0", 32))], 'Invalid Ristretto point'];
        yield 'evaluated message invalid encoding' => ['registration response', ['evaluated_message' => '@invalid'], 'Invalid base64 value'];
        yield 'server key wrong length' => ['registration response', ['server_public_key' => 'AA'], 'Invalid protocol field: server_public_key'];
        yield 'envelope missing' => ['registration upload', ['envelope' => null], 'Missing protocol field: envelope'];
        yield 'masking key wrong length' => ['registration upload', ['masking_key' => 'AA'], 'Invalid protocol field: masking_key'];
        yield 'missing request id' => ['KE1', ['request_id' => null], 'Missing protocol field: request_id'];
        yield 'client nonce wrong length' => ['KE1', ['client_nonce' => 'AA'], 'Invalid protocol field: client_nonce'];
        yield 'client key share invalid point' => ['KE1', ['client_public_keyshare' => Util::b64(str_repeat("\xff", 32))], 'Invalid Ristretto point'];
        yield 'masking nonce missing' => ['KE2', ['masking_nonce' => null], 'Missing protocol field: masking_nonce'];
        yield 'masked response wrong length' => ['KE2', ['masked_response' => 'AA'], 'Invalid protocol field: masked_response'];
        yield 'server key share identity element' => ['KE2', ['server_public_keyshare' => Util::b64(str_repeat("\0", 32))], 'Invalid Ristretto point'];
        yield 'client MAC wrong length' => ['KE3', ['client_mac' => 'AA'], 'Invalid protocol field: client_mac'];
    }

    /**
     * @param 'KE1'|'KE2'|'KE3' $stage
     * @param array<string, string> $response
     * @return array<string, mixed>
     */
    private static function loginMessage(string $stage, Server $server, Client $client, array $response): array
    {
        $server->register($client->registerFinish($response));
        $ke1 = $client->loginStart('test-user', 'fixture password');
        if ($stage === 'KE1') {
            return $ke1;
        }
        $ke2 = $server->loginRespond($ke1);
        return $stage === 'KE2' ? $ke2 : $client->loginFinish($ke2);
    }
}
