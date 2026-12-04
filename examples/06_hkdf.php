<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Latch\Opaque\Crypto\HKDF;

$inputKeyMaterial = 'example input key material';
$salt = 'example salt';
$prk = HKDF::extract($inputKeyMaterial, $salt);
$expanded = HKDF::expand($prk, 'example-info', 32);
$derived = HKDF::derive($inputKeyMaterial, 'example-info', 32, $salt);
$labeled = HKDF::expandLabel($prk, 'SessionKey', hash('sha512', 'example transcript', true), 32);

printf(
    "HKDF operations completed\nPRK: %d bytes\nExpanded key: %d bytes\nDerived key: %d bytes\nLabeled key: %d bytes\n",
    strlen($prk),
    strlen($expanded),
    strlen($derived),
    strlen($labeled),
);
