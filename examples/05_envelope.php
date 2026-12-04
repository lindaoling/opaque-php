<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Envelope\Envelope;
use Latch\Opaque\OPRF\Ristretto255;

$randomizedPassword = random_bytes(64);
$serverPrivateKey = Ristretto255::randomScalar();
$serverPublicKey = Ristretto255::baseMultiply($serverPrivateKey);

$stored = Envelope::store($randomizedPassword, $serverPublicKey, 'server-id', 'client-id');
$recovered = Envelope::recover(
    $randomizedPassword,
    $serverPublicKey,
    $stored['envelope'],
    'server-id',
    'client-id',
);

printf(
    "Envelope store/recover completed\nEnvelope length: %d bytes\nClient public keys match: %s\nExport keys match: %s\n",
    strlen($stored['envelope']),
    $stored['client_public'] === $recovered['client_public'] ? 'yes' : 'no',
    $stored['export_key'] === $recovered['export_key'] ? 'yes' : 'no',
);
