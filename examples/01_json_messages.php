<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Protocol\Message;
use Latch\Opaque\Server\Server;

$server = new Server();
$client = new Client();

// Encode each message at the transport boundary. The protocol itself uses arrays.
$registrationRequest = Message::encode($client->registerStart('json-user', 'a password'));
$registrationResponse = Message::encode($server->registerRespond($registrationRequest));
$registrationUpload = Message::encode($client->registerFinish($registrationResponse));
$server->register($registrationUpload);

$ke1 = Message::encode($client->loginStart('json-user', 'a password'));
$ke2 = Message::encode($server->loginRespond($ke1));
$ke3 = Message::encode($client->loginFinish($ke2));
$server->loginFinish($ke3);

$decoded = Message::decode($ke2);
printf(
    "JSON transport completed\nKE2 type: %s\nSession keys match: %s\n",
    $decoded['type'],
    $client->getSessionKey() === $server->getSessionKey() ? 'yes' : 'no',
);
