<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Server\Server;

$context = 'example-service-v1';
$serverIdentity = 'example-server-identity';
$server = new Server(null, null, $context, $serverIdentity);
$client = new Client($context, $serverIdentity);

$response = $server->registerRespond($client->registerStart('context-user', 'password'));
$server->register($client->registerFinish($response));

$loginResponse = $server->loginRespond($client->loginStart('context-user', 'password'));
$server->loginFinish($client->loginFinish($loginResponse));

printf(
    "Custom context and identity completed\nContext: %s\nMutual authentication: %s\n",
    $context,
    $client->getSessionKey() === $server->getSessionKey() ? 'yes' : 'no',
);
