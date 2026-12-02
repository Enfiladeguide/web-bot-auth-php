<?php

/*
 * Serves the key directory at /.well-known/http-message-signatures-directory.
 *
 * Route that path to this script, over HTTPS only. Configuration:
 *   WBA_KEY_FILE      file holding the key (mode 0600). While you replace a key, list both
 *                     files, separated by a comma: the new one and the old one
 *   WBA_AUTHORITIES   comma-separated hosts this directory is served under,
 *                     as they appear in a Host header: bot.example,www.bot.example
 *
 * Try it locally:  WBA_KEY_FILE=key WBA_AUTHORITIES=localhost:8080 php -S localhost:8080 examples/serve-directory.php
 */

declare(strict_types=1);

use Enfiladeguide\WebBotAuth\Directory;
use Enfiladeguide\WebBotAuth\KeyPair;

require __DIR__ . '/../autoload.php';

$directory = new Directory(
    array_map(KeyPair::fromFile(...), explode(',', (string) getenv('WBA_KEY_FILE'))),
    explode(',', (string) getenv('WBA_AUTHORITIES')),
);

// Under `php -S` this script receives every path; a real server routes only the one.
if (PHP_SAPI === 'cli-server' && parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH) !== Directory::WELL_KNOWN_PATH) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Not found\n";

    return;
}

try {
    $response = $directory->respond($_SERVER['HTTP_HOST'] ?? '');
} catch (UnexpectedValueException) {
    // A Host the directory is not published under: no signature, no key set.
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Not found\n";

    return;
}

foreach ($response->headerLines() as $line) {
    header($line);
}
header('Cache-Control: max-age=3600');
// Send the body exactly as is: Content-Digest covers these bytes. Do not let the
// server compress, re-encode or add a newline to it.
echo $response->body;
