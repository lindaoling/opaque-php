<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\OPRF\Ristretto255;
use Latch\Opaque\Protocol\Ake;

$clientSecret = Ristretto255::randomScalar();
$serverSecret = Ristretto255::randomScalar();
$clientShare = Ristretto255::baseMultiply($clientSecret);
$serverShare = Ristretto255::baseMultiply($serverSecret);
$preamble = Ake::preamble(
    'example-context',
    'alice',
    'client-ke1',
    'example-server',
    'credential-response',
    random_bytes(32),
    $serverShare,
);
$keys = Ake::deriveKeys(
    Ristretto255::multiply($clientSecret, $serverShare),
    $preamble,
);
$plaintext = 'same-length protocol data';
$mask = random_bytes(strlen($plaintext));
$roundTrip = Ake::xor(Ake::xor($plaintext, $mask), $mask);

printf(
    "AKE helpers completed\nPreamble length: %d bytes\nSession key length: %d bytes\nXOR round trip: %s\n",
    strlen($preamble),
    strlen($keys['session_key']),
    $roundTrip === $plaintext ? 'yes' : 'no',
);
