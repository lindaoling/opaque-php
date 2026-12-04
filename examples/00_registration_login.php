<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Server\Server;

$server = new Server();
$client = new Client();

$registrationResponse = $server->registerRespond(
    $client->registerStart('alice', 'correct horse battery staple'),
);
$server->register($client->registerFinish($registrationResponse));

$ke2 = $server->loginRespond(
    $client->loginStart('alice', 'correct horse battery staple'),
);
$ke3 = $client->loginFinish($ke2);
$server->loginFinish($ke3);
$sessionKey = $client->completeLogin();

printf(
    "OPAQUE login completed\nServer public key length: %d bytes\nSession keys match: %s\nSession key length: %d bytes\nExport key length: %d bytes\n",
    strlen($server->getPublicKey()),
    $client->getSessionKey() === $server->getSessionKey() ? 'yes' : 'no',
    strlen($sessionKey),
    strlen((string) $client->getExportKey()),
);
