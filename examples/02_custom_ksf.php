<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Server\Server;

// Production deployments should choose fixed, independently reviewed KSF parameters.
$ksf = static fn(string $oprfOutput): string => sodium_crypto_pwhash(
    64,
    $oprfOutput,
    str_repeat("\0", SODIUM_CRYPTO_PWHASH_SALTBYTES),
    1,
    2 ** 21,
    SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
);

$server = new Server();
$client = new Client('', null, $ksf);

$response = $server->registerRespond($client->registerStart('argon-user', 'password'));
$server->register($client->registerFinish($response));

$loginResponse = $server->loginRespond($client->loginStart('argon-user', 'password'));
$server->loginFinish($client->loginFinish($loginResponse));

printf(
    "Custom KSF completed\nSession key length: %d bytes\n",
    strlen((string) $client->getSessionKey()),
);
