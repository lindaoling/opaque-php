<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\OPRF\Ristretto255;

$password = 'correct horse battery staple';
$hashToGroup = Ristretto255::hashToGroup($password);
$hashToScalar = Ristretto255::hashToScalar($password);
$blindResult = Ristretto255::blind($password);
$oprfKey = Ristretto255::deriveKey(random_bytes(32), 'example-oprf-key');
$evaluated = Ristretto255::evaluate($blindResult['blinded'], $oprfKey);
$oprfOutput = Ristretto255::finalize($password, $blindResult['blind'], $evaluated);
$basePoint = Ristretto255::baseMultiply($oprfKey);
$multipliedPoint = Ristretto255::multiply($hashToScalar, $hashToGroup);

printf(
    "Ristretto255 OPRF completed\nHash-to-group point: %d bytes\nHash-to-scalar: %d bytes\nBlinded point: %d bytes\nEvaluated point: %d bytes\nBase multiplication: %d bytes\nPoint multiplication: %d bytes\nFinal output: %d bytes\n",
    strlen($hashToGroup),
    strlen($hashToScalar),
    strlen($blindResult['blinded']),
    strlen($evaluated),
    strlen($basePoint),
    strlen($multipliedPoint),
    strlen($oprfOutput),
);
