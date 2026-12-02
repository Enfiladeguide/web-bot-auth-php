<?php

declare(strict_types=1);

namespace Enfiladeguide\WebBotAuth;

use InvalidArgumentException;
use UnexpectedValueException;

/**
 * The key directory an agent publishes at
 * `https://<host>/.well-known/http-message-signatures-directory`.
 *
 * It is a JWK Set holding the agent's public keys: one in normal operation,
 * the old and the new one together while a key is being replaced. The response
 * carries one signature per key (draft-ietf-webbotauth-httpsig-protocol,
 * appendix B): each covers the authority of the request that fetched the
 * directory and the Content-Digest of the body, so a verifier can tell that
 * whoever serves the key set holds the keys, and that the key set was not
 * re-served under another host.
 */
final class Directory
{
    public const WELL_KNOWN_PATH = '/.well-known/http-message-signatures-directory';
    public const MEDIA_TYPE = 'application/http-message-signatures-directory+json';

    /** @var list<KeyPair> */
    private readonly array $keys;

    /** @var list<string> */
    private readonly array $authorities;

    /**
     * @param KeyPair|list<KeyPair> $keys the key, or the keys, to publish, in the order they are
     *                                    listed. To replace a key, publish the new one next to
     *                                    the old one, start signing requests with the new one,
     *                                    then drop the old one.
     * @param list<string> $authorities   the hosts this directory is served under, as in a Host
     *                                    header (`example.com`, `example.com:8443`). A request for
     *                                    any other host gets no signature, so a key cannot be made
     *                                    to vouch for a name it was not published under.
     */
    public function __construct(KeyPair|array $keys, array $authorities)
    {
        $keys = $keys instanceof KeyPair ? [$keys] : array_values($keys);
        if ($keys === []) {
            throw new InvalidArgumentException('Give at least one key.');
        }
        $seen = [];
        foreach ($keys as $key) {
            if (!$key instanceof KeyPair) {
                throw new InvalidArgumentException('Every key must be a KeyPair.');
            }
            if (isset($seen[$key->thumbprint()])) {
                throw new InvalidArgumentException('The same key is listed twice.');
            }
            $seen[$key->thumbprint()] = true;
        }
        $this->keys = $keys;

        if ($authorities === []) {
            throw new InvalidArgumentException('Give at least one authority the directory is served under.');
        }
        $normalized = [];
        foreach ($authorities as $host) {
            if (!is_string($host)) {
                throw new InvalidArgumentException('Every authority must be a string.');
            }
            $normalized[] = Signer::authorityOfHostHeader($host);
        }
        $this->authorities = $normalized;
    }

    /**
     * The signed response to a request whose Host header is $hostHeader.
     *
     * @param int      $lifetime seconds the response signature stays valid. The draft advises
     *                           setting it well beyond how often anyone republishes the key set;
     *                           a day is the default.
     * @param int|null $created  the signing time as a Unix timestamp; now by default. Set it
     *                           only to get reproducible output.
     *
     * @throws UnexpectedValueException if the host is not one of the directory's authorities;
     *                                  answer 404 (or 421) in that case
     */
    public function respond(string $hostHeader, int $lifetime = 86400, ?int $created = null): DirectoryResponse
    {
        if ($lifetime < 1 || $lifetime > Message::MAX_INTEGER) {
            throw new InvalidArgumentException('The lifetime must be at least one second, and a number Structured Fields can carry.');
        }
        $created ??= time();
        if ($created < 0 || $created > Message::MAX_INTEGER) {
            throw new InvalidArgumentException('created must be a Unix timestamp.');
        }
        try {
            $authority = Signer::authorityOfHostHeader($hostHeader);
        } catch (InvalidArgumentException $e) {
            throw new UnexpectedValueException('The Host header is not a valid authority.', 0, $e);
        }
        if (!in_array($authority, $this->authorities, true)) {
            throw new UnexpectedValueException('The directory is not served under this host.');
        }

        $entries = [];
        foreach ($this->keys as $key) {
            $jwk = $key->jwk();
            $entries[] = ['kty' => $jwk['kty'], 'crv' => $jwk['crv'], 'kid' => $key->thumbprint(), 'x' => $jwk['x'], 'use' => 'sig'];
        }
        $body = json_encode(['keys' => $entries], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $digest = 'sha-256=:' . base64_encode(hash('sha256', $body, true)) . ':';

        // One signature per key. A verifier picks the one it needs by keyid, not by label:
        // a single key is labelled `binding` as in the draft's test vector, several keys
        // `binding0`, `binding1`, … as other implementations label them.
        $inputs = [];
        $signatures = [];
        foreach ($this->keys as $index => $key) {
            $signed = Message::sign(
                $key,
                ['"@authority";req' => $authority, '"content-digest"' => $digest],
                [
                    'created' => $created,
                    'expires' => $created + $lifetime,
                    'keyid' => $key->thumbprint(),
                    'tag' => 'http-message-signatures-directory',
                ],
                count($this->keys) === 1 ? 'binding' : 'binding' . $index,
            );
            $inputs[] = $signed['input'];
            $signatures[] = $signed['signature'];
        }

        return new DirectoryResponse($body, [
            'Content-Type' => self::MEDIA_TYPE,
            'Content-Digest' => $digest,
            'Signature-Input' => implode(', ', $inputs),
            'Signature' => implode(', ', $signatures),
        ]);
    }
}
