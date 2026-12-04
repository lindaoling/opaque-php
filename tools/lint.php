<?php

declare(strict_types=1);

$directories = [__DIR__ . '/../src', __DIR__ . '/../tests', __DIR__ . '/../examples'];
$files = [];
foreach ($directories as $directory) {
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory));
    foreach ($iterator as $file) {
        if ($file->isFile() && $file->getExtension() === 'php') {
            $files[] = $file->getPathname();
        }
    }
}

$failed = false;
foreach ($files as $file) {
    passthru(PHP_BINARY . ' -l ' . escapeshellarg($file), $exitCode);
    $failed = $failed || $exitCode !== 0;
}
exit($failed ? 1 : 0);
