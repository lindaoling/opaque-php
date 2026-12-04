<?php

declare(strict_types=1);

namespace Latch\Opaque\Protocol;

use Latch\Opaque\Crypto\Util;

final class Message
{
    public static function encode(array $message): string
    {
        return Util::jsonEncode($message);
    }
    public static function decode(string $message): array
    {
        return Util::jsonDecode($message);
    }
}
