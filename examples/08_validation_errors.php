<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Client\Client;
use Latch\Opaque\Exception\ProtocolException;
use Latch\Opaque\Protocol\Message;

$checks = [];

try {
    (new Client())->registerFinish(['username' => 'unknown']);
} catch (ProtocolException $exception) {
    $checks[] = $exception->getMessage();
}

try {
    Message::decode('{"invalid":');
} catch (ProtocolException $exception) {
    $checks[] = $exception->getMessage();
}

try {
    Message::decode('{"valid":true}');
    (new Client())->loginFinish(['request_id' => 'missing-state']);
} catch (ProtocolException $exception) {
    $checks[] = $exception->getMessage();
}

printf("Validation failures are explicit (%d checks):\n- %s\n", count($checks), implode("\n- ", $checks));
