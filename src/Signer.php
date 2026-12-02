<?php

declare(strict_types=1);

namespace Enfiladeguide\WebBotAuth;

use InvalidArgumentException;

/**
 * Signs outgoing HTTP requests as a Web Bot Auth agent.
 *
 * Every request carries three fields:
 *
 *     Signature-Agent: sig1="https://bot.example/.well-known/http-message-signatures-directory"
 *     Signature-Input: sig1=("@authority" "signature-agent";key="sig1");created=…;keyid="…";alg="ed25519";expires=…;nonce="…";tag="web-bot-auth"
 *     Signature: sig1=:…:
 *
 * By default the signature covers the request authority (host and non-default
 * port) and the Signature-Agent member, nothing else: the minimum the draft
 * requires. Such a signature verifies against any method, path and body sent
 * to that authority until `expires`. Pass `$cover` to narrow it to the method,
 * the path and the query of one request, and keep the lifetime short: the
 * draft asks agents that want a narrower signature to cover more (section 5.2).
 *
 * A signature is only valid for the authority it was made for. When a client
 * follows a redirect to another host, it must sign the next request again.
 * Call {@see headers()} once per request, for the URL actually requested.
 */
final class Signer
{
    /** Covers the request method (RFC 9421 section 2.2.1). */
    public const METHOD = '@method';
    /** Covers the path of the request target (RFC 9421 section 2.2.6). */
    public const PATH = '@path';
    /**
     * Covers the whole query string (RFC 9421 section 2.2.7). The draft itself lists
     * `@target-uri` and `@query-param` for the query; this is the component of RFC 9421
     * that covers the query as a whole.
     */
    public const QUERY = '@query';

    /** Path characters of RFC 3986 section 3.3: pchar and "/" (\x7e is "~", the pattern delimiter). A query may hold "?" as well. */
    private const PATH_CHARACTERS = '(?:[A-Za-z0-9._\x7e!$&\'()*+,;=:@/-]|%[0-9A-Fa-f]{2})';

    private readonly string $agent;

    /** @var list<string> */
    private readonly array $cover;

    /**
     * @param string $signatureAgent HTTPS URL of the JWK Set that holds the public key. The
     *                               current draft makes this a direct URL, normally
     *                               `https://<your host>/.well-known/http-message-signatures-directory`.
     *                               It is sent as given, so it must already be a plain RFC 3986
     *                               URL: no userinfo, no fragment, nothing left to percent-encode.
     * @param int    $lifetime       seconds between `created` and `expires`; the draft recommends
     *                               at most 24 hours
     * @param string $label          signature label, `sig1` by default
     * @param list<string> $cover    components to cover besides the authority and the
     *                               Signature-Agent member: any of {@see METHOD}, {@see PATH},
     *                               {@see QUERY}. Empty by default.
     */
    public function __construct(
        private readonly KeyPair $key,
        string $signatureAgent,
        private readonly int $lifetime = 300,
        private readonly string $label = 'sig1',
        array $cover = [],
    ) {
        $url = '~^https://[^/?#@]+(?:/' . self::PATH_CHARACTERS . '*)?(?:\?(?:' . self::PATH_CHARACTERS . '|\?)*)?\z~';
        try {
            $plain = preg_match($url, $signatureAgent) === 1 && self::split($signatureAgent)['host'] !== '';
        } catch (InvalidArgumentException) {
            $plain = false;
        }
        if (!$plain) {
            throw new InvalidArgumentException('The Signature-Agent value must be an absolute https URL with no userinfo and no fragment, percent-encoded where needed.');
        }
        if ($lifetime < 1 || $lifetime > Message::MAX_INTEGER) {
            throw new InvalidArgumentException('The lifetime must be at least one second, and a number Structured Fields can carry.');
        }
        if (!Message::isKey($label)) {
            throw new InvalidArgumentException('The signature label is not a valid Structured Fields key.');
        }
        foreach ($cover as $component) {
            if (!in_array($component, [self::METHOD, self::PATH, self::QUERY], true)) {
                throw new InvalidArgumentException('Only @method, @path and @query can be covered in addition.');
            }
        }
        $this->agent = Message::string($signatureAgent);
        $this->cover = $cover;
    }

    /**
     * The signature fields for a request to $url.
     *
     * When the path or the query is covered, $url must be exactly what the client puts on the
     * wire: already percent-encoded, with no dot segments left for the client to resolve.
     *
     * @param string      $method  the request method as sent; it only matters when
     *                             {@see METHOD} is covered
     * @param int|null    $created the signing time as a Unix timestamp; now by default. Set it
     *                             only to get reproducible output.
     * @param string|null $nonce   the nonce; 64 random bytes in base64 by default. Set it only
     *                             to get reproducible output: a nonce must not repeat.
     *
     * @return array{'Signature-Agent': string, 'Signature-Input': string, 'Signature': string}
     */
    public function headers(string $url, string $method = 'GET', ?int $created = null, ?string $nonce = null): array
    {
        $created ??= time();
        if ($created < 0 || $created > Message::MAX_INTEGER) {
            throw new InvalidArgumentException('created must be a Unix timestamp.');
        }
        $parts = self::split($url);
        $components = [];
        if (in_array(self::METHOD, $this->cover, true)) {
            // RFC 9110 token. The value is signed as sent: method names are case-sensitive.
            if (preg_match('/^[!#$%&\'*+.^_`|~0-9A-Za-z-]+\z/', $method) !== 1) {
                throw new InvalidArgumentException('Not a valid request method.');
            }
            $components['"@method"'] = $method;
        }
        $components['"@authority"'] = self::join($parts['host'], $parts['port'], $parts['scheme']);
        if (in_array(self::PATH, $this->cover, true)) {
            $components['"@path"'] = self::path($parts['path']);
        }
        if (in_array(self::QUERY, $this->cover, true)) {
            $components['"@query"'] = '?' . self::query($parts['query']);
        }
        $components['"signature-agent";key="' . $this->label . '"'] = $this->agent;
        $signed = Message::sign(
            $this->key,
            $components,
            [
                'created' => $created,
                'keyid' => $this->key->thumbprint(),
                'alg' => 'ed25519',
                'expires' => $created + $this->lifetime,
                'nonce' => $nonce ?? base64_encode(random_bytes(64)),
                'tag' => 'web-bot-auth',
            ],
            $this->label,
        );

        return [
            'Signature-Agent' => $this->label . '=' . $this->agent,
            'Signature-Input' => $signed['input'],
            'Signature' => $signed['signature'],
        ];
    }

    /**
     * Same as {@see headers()}, as `Name: value` lines (for CURLOPT_HTTPHEADER).
     *
     * @return list<string>
     */
    public function headerLines(string $url, string $method = 'GET', ?int $created = null, ?string $nonce = null): array
    {
        $lines = [];
        foreach ($this->headers($url, $method, $created, $nonce) as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }

        return $lines;
    }

    /**
     * The `@authority` component of a request to $url (RFC 9421 section 2.2.3):
     * the host in lower case, plus the port unless it is the default of the scheme.
     *
     * Pass the URL as it goes on the wire: an internationalized host must
     * already be in its ASCII (punycode) form.
     */
    public static function authority(string $url): string
    {
        $parts = self::split($url);

        return self::join($parts['host'], $parts['port'], $parts['scheme']);
    }

    /**
     * The authority for a bare `Host` header value such as `example.com:8443`,
     * assuming https.
     *
     * @internal
     */
    public static function authorityOfHostHeader(string $host): string
    {
        // uri-host [ ":" port ] and nothing else: no scheme, userinfo, path or whitespace.
        [$name, $port] = self::hostAndPort($host);

        return self::join($name, $port, 'https');
    }

    /**
     * Takes an absolute http or https URL apart without repairing it.
     *
     * The host and the port are checked strictly, because they are always signed. PHP's
     * parse_url() is not used: it replaces control characters with "_" and cuts a port at
     * the first character that is not a digit, which would sign for a host nobody asked for.
     *
     * @return array{scheme: string, host: string, port: int|null, path: string, query: string}
     */
    private static function split(string $url): array
    {
        if (preg_match('~^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(?:\?([^#]*))?~', $url, $m) !== 1) {
            throw new InvalidArgumentException('The URL must be an absolute http or https URL.');
        }
        $scheme = strtolower($m[1]);
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new InvalidArgumentException('The URL must be an absolute http or https URL.');
        }
        $at = strrpos($m[2], '@');
        [$host, $port] = self::hostAndPort($at === false ? $m[2] : substr($m[2], $at + 1)); // userinfo is not part of @authority

        return ['scheme' => $scheme, 'host' => $host, 'port' => $port, 'path' => $m[3], 'query' => $m[4] ?? ''];
    }

    /**
     * @return array{string, int|null} the host in lower case and the port, if one is given
     */
    private static function hostAndPort(string $value): array
    {
        if (preg_match('/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::([0-9]{1,5}))?\z/', $value, $m) !== 1) {
            throw new InvalidArgumentException('Not a valid host: an ASCII name or a bracketed IPv6 address, optionally with a numeric port.');
        }
        $host = strtolower($m[1]);
        $port = isset($m[2]) ? (int) $m[2] : null;
        if ($port !== null && $port > 65535) {
            throw new InvalidArgumentException('The port is out of range.');
        }
        if ($host[0] === '[') {
            $address = @inet_pton(substr($host, 1, -1));
            if ($address === false || strlen($address) !== 16) {
                throw new InvalidArgumentException('Not a valid IPv6 address.');
            }

            return [$host, $port];
        }
        if (preg_match('/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?\z/', $host) !== 1) {
            throw new InvalidArgumentException('Not a valid host name: it has an empty label.');
        }
        // A name whose last label is a number is read as an IPv4 address, and clients rewrite
        // the short, octal and hexadecimal spellings. Only the plain dotted form passes.
        $labels = explode('.', rtrim($host, '.'));
        $octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])';
        if (
            preg_match('/^(?:[0-9]+|0x[0-9a-f]*)\z/', $labels[count($labels) - 1]) === 1
            && preg_match('/^(?:' . $octet . '\.){3}' . $octet . '\z/', $host) !== 1
        ) {
            throw new InvalidArgumentException('Not a valid host: write an IPv4 address as four decimal numbers.');
        }

        return [$host, $port];
    }

    private static function join(string $host, ?int $port, string $scheme): string
    {
        if ($port === null || ($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) {
            return $host;
        }

        return $host . ':' . $port;
    }

    /**
     * The path as it is signed: `/` when the URL has none.
     *
     * A client sends what it makes of the URL, and a verifier signs what it received. The two
     * agree only if the client has nothing to repair, so a path is refused here when it holds
     * anything but RFC 3986 path characters and complete percent escapes, or a dot segment:
     * better an exception at the signer than a signature that fails at the other end.
     */
    private static function path(string $path): string
    {
        if (preg_match('~^' . self::PATH_CHARACTERS . '*\z~', $path) !== 1) {
            throw new InvalidArgumentException('To cover the path, percent-encode it first: only RFC 3986 characters and complete %XX escapes are sent unchanged.');
        }
        if (preg_match('~/(?:\.|%2[Ee]){1,2}(?:/|\z)~', $path) === 1) {
            throw new InvalidArgumentException('To cover the path, resolve "." and ".." segments first: clients differ in whether they send them.');
        }

        return $path === '' ? '/' : $path;
    }

    /** The query without its `?`, under the same rule as {@see path()}. */
    private static function query(string $query): string
    {
        if (preg_match('~^(?:' . self::PATH_CHARACTERS . '|\?)*\z~', $query) !== 1) {
            throw new InvalidArgumentException('To cover the query, percent-encode it first: only RFC 3986 characters and complete %XX escapes are sent unchanged.');
        }

        return $query;
    }
}
