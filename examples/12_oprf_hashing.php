<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\OPRF\Ristretto255;

$scalar = Ristretto255::hashToScalar('example input');
$point = Ristretto255::hashToGroup('example input');
$randomScalar = Ristretto255::randomScalar();
$randomPoint = Ristretto255::baseMultiply($randomScalar);
$multipliedPoint = Ristretto255::multiply($scalar, $randomPoint);

printf(
    "Ristretto255 hashing and group operations completed\nScalar: %d bytes\nHashed point: %d bytes\nMultiplied point: %d bytes\n",
    strlen($scalar),
    strlen($point),
    strlen($multipliedPoint),
);
