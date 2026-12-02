<?php

/*
 * Fetches a URL with a signed request and follows redirects by hand.
 *
 * A signature covers the authority (host and port) of one request. If a client followed
 * redirects on its own, the signature made for the first host would travel to the second
 * and fail there. So every hop is signed again, for the URL it actually goes to.
 *
 *   WBA_KEY_FILE    file holding the key (mode 0600)
 *   WBA_AGENT       https URL of your key directory
 *   WBA_USER_AGENT  your bot's User-Agent
 *   WBA_COVER       optional: what else to cover, for example "@method,@path,@query"
 *
 * Usage: php examples/fetch.php https://example.com/
 */

declare(strict_types=1);

use Enfiladeguide\WebBotAuth\KeyPair;
use Enfiladeguide\WebBotAuth\Signer;

require __DIR__ . '/../autoload.php';

/** @return array{status: int, headers: list<string>, body: string, url: string} */
function fetchSigned(Signer $signer, string $userAgent, string $url, int $maxHops = 5): array
{
    for ($hop = 0; $hop <= $maxHops; $hop++) {
        $context = stream_context_create(['http' => [
            'method' => 'GET',
            'header' => implode("\r\n", array_merge(['User-Agent: ' . $userAgent], $signer->headerLines($url, 'GET'))),
            'follow_location' => 0,
            'ignore_errors' => true,
            'timeout' => 30,
        ]]);
        $body = file_get_contents($url, false, $context);
        $headers = $http_response_header ?? [];
        if ($body === false || $headers === []) {
            throw new RuntimeException("No response from $url");
        }
        preg_match('#^HTTP/\S+ (\d{3})#', $headers[0], $m);
        $status = (int) ($m[1] ?? 0);
        $location = null;
        foreach ($headers as $line) {
            if (stripos($line, 'Location:') === 0) {
                $location = trim(substr($line, 9));
            }
        }
        if ($status >= 300 && $status < 400 && $location !== null) {
            $next = resolve($url, $location);
            if (preg_match('#^https?://#i', $next) !== 1) {
                throw new RuntimeException("Redirect to something that is not http or https: $next");
            }
            if (stripos($url, 'https://') === 0 && stripos($next, 'https://') !== 0) {
                // Over plain http anyone on the path could read the signature and reuse it.
                throw new RuntimeException("Refusing a redirect from https to http: $next");
            }
            $url = $next; // the next loop iteration signs for the new authority

            continue;
        }

        return ['status' => $status, 'headers' => $headers, 'body' => $body, 'url' => $url];
    }
    throw new RuntimeException('Too many redirects');
}

/**
 * Resolves a Location value against the URL that returned it (RFC 3986 section 5.2),
 * without the fragment. Dot segments are removed, so the result can be signed with
 * the path covered.
 */
function resolve(string $base, string $location): string
{
    $pattern = '~^(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?~';
    preg_match($pattern, $base, $b, PREG_UNMATCHED_AS_NULL);
    preg_match($pattern, $location, $r, PREG_UNMATCHED_AS_NULL);
    [$scheme, $authority, $path, $query] = [$r[1] ?? null, $r[2] ?? null, $r[3] ?? '', $r[4] ?? null];
    $basePath = $b[3] ?? '';

    if ($scheme === null) {
        $scheme = $b[1] ?? '';
        if ($authority === null) {
            $authority = $b[2] ?? '';
            if ($path === '') {
                $path = $basePath;
                $query ??= $b[4] ?? null;
            } elseif ($path[0] !== '/') {
                $path = ($basePath === '' ? '/' : substr($basePath, 0, (int) strrpos($basePath, '/') + 1)) . $path;
            }
        }
    }

    return $scheme . '://' . $authority . removeDotSegments($path) . ($query === null ? '' : '?' . $query);
}

/** RFC 3986 section 5.2.4. */
function removeDotSegments(string $path): string
{
    $output = [];
    $segments = explode('/', $path);
    $last = count($segments) - 1;
    foreach ($segments as $index => $segment) {
        if ($segment === '.' || $segment === '..') {
            if ($segment === '..' && count($output) > 1) {
                array_pop($output);
            }
            if ($index === $last) {
                $output[] = ''; // "/a/b/.." ends as "/a/"
            }

            continue;
        }
        $output[] = $segment;
    }

    return implode('/', $output);
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    if ($argc !== 2) {
        fwrite(STDERR, "Usage: php examples/fetch.php <url>\n");
        exit(2);
    }
    $signer = new Signer(
        KeyPair::fromFile((string) getenv('WBA_KEY_FILE')),
        (string) getenv('WBA_AGENT'),
        cover: array_values(array_filter(explode(',', (string) getenv('WBA_COVER')))),
    );
    $result = fetchSigned($signer, (string) getenv('WBA_USER_AGENT'), $argv[1]);
    echo $result['status'] . ' ' . $result['url'] . ' (' . strlen($result['body']) . " bytes)\n";
}
