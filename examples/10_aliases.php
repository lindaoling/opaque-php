<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\OpaqueClient;
use Latch\Opaque\Server\OpaqueServer;

$client = new OpaqueClient();
$server = new OpaqueServer();

printf(
    "Descriptive aliases loaded\nOpaqueClient parent: %s\nOpaqueServer parent: %s\n",
    get_parent_class($client),
    get_parent_class($server),
);
