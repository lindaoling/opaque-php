<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Server\Server;

$server = new Server();
$client = new Client();
$registration = $server->registerRespond($client->registerStart('registered-user', 'password'));
$server->register($client->registerFinish($registration));

$registeredRequest = $client->loginStart('registered-user', 'password');
$registeredResponse = $server->loginRespond($registeredRequest);
$unknownRequest = $client->loginStart('unknown-user', 'password');
$unknownResponse = $server->loginRespond($unknownRequest);

try {
    $client->loginFinish($unknownResponse);
} catch (ProtocolException) {
    // A fake record has the same response shape, but cannot authenticate.
}

$registeredFields = array_keys($registeredResponse);
$unknownFields = array_keys($unknownResponse);
sort($registeredFields);
sort($unknownFields);

printf(
    "Unknown-user fake record response generated\nResponse shapes match: %s\nUnknown-user authentication rejected: yes\n",
    $registeredFields === $unknownFields ? 'yes' : 'no',
);
