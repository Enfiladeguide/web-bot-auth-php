<?php

declare(strict_types=1);

namespace Enfiladeguide\WebBotAuth;

/**
 * A signed key directory response: the exact body bytes and the headers that
 * go with them.
 *
 * Send the body unchanged. Content-Digest is computed over these bytes, so a
 * server that compresses, pretty-prints or appends a newline breaks the
 * signature. The body is short and a media type outside the usual gzip lists
 * keeps most servers from compressing it.
 */
final class DirectoryResponse
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public readonly string $body,
        public readonly array $headers,
    ) {
    }

    /**
     * @return list<string> `Name: value` lines, for PHP's header()
     */
    public function headerLines(): array
    {
        $lines = [];
        foreach ($this->headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }

        return $lines;
    }
}
