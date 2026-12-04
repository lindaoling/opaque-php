<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Crypto\Util;

$binary = "opaque\0utilities";
$encoded = Util::b64($binary);
$decoded = Util::unb64($encoded);
$json = Util::jsonEncode(['type' => 'example', 'value' => $encoded]);
$message = Util::jsonDecode($json);
$required = Util::requireString($message, 'type');

printf(
    "Utility helpers completed\nBase64 round trip: %s\nJSON type: %s\nRequired field: %s\n",
    $decoded === $binary ? 'yes' : 'no',
    $message['type'],
    $required,
);
