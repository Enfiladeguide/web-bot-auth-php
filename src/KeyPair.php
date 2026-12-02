<?php

declare(strict_types=1);

namespace Enfiladeguide\WebBotAuth;

use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;
use SodiumException;

/**
 * An Ed25519 signing key.
 *
 * Only {@see seed()} returns the private seed. var_dump() and print_r() show the
 * thumbprint in its place, the object refuses to be serialized, and the arguments
 * that carry key material are hidden from stack traces. var_export() and an
 * (array) cast still expose it, as they do the private properties of any object.
 * Keep the key file out of the web root and out of version control.
 */
final class KeyPair
{
    private function __construct(
        #[SensitiveParameter] private readonly string $secretKey,
        private readonly string $publicKey,
    ) {
    }

    /** From a raw 32-byte Ed25519 seed (the private key in RFC 8032 terms). */
    public static function fromSeed(#[SensitiveParameter] string $seed): self
    {
        if (strlen($seed) !== SODIUM_CRYPTO_SIGN_SEEDBYTES) {
            throw new InvalidArgumentException('An Ed25519 seed is exactly 32 bytes.');
        }
        $pair = sodium_crypto_sign_seed_keypair($seed);

        return new self(sodium_crypto_sign_secretkey($pair), sodium_crypto_sign_publickey($pair));
    }

    /**
     * From the standard-alphabet base64 encoding of the 32-byte seed, with padding.
     * Whitespace around it is ignored, as a file ends with a newline; anything
     * else that is not canonical base64 is refused.
     */
    public static function fromBase64Seed(#[SensitiveParameter] string $base64): self
    {
        try {
            $seed = sodium_base642bin(trim($base64), SODIUM_BASE64_VARIANT_ORIGINAL);
        } catch (SodiumException) {
            // Not chained: the original exception would carry the seed in its trace.
            throw new InvalidArgumentException('The seed is not valid base64 (standard alphabet, with padding).');
        }

        return self::fromSeed($seed);
    }

    /**
     * From an unencrypted PKCS #8 private key in PEM (RFC 8410), as written by
     * `openssl genpkey -algorithm ed25519`.
     */
    public static function fromPem(#[SensitiveParameter] string $pem): self
    {
        if (preg_match('/^\s*-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+\/=\s]+?)\s*-----END PRIVATE KEY-----\s*\z/', $pem, $m) !== 1) {
            throw new InvalidArgumentException('Not an unencrypted PKCS #8 private key in PEM ("BEGIN PRIVATE KEY").');
        }
        $der = base64_decode((string) preg_replace('/\s+/', '', $m[1]), true);
        // PrivateKeyInfo, version 0, algorithm id-Ed25519 (1.3.101.112), an OCTET STRING holding the 32-byte seed.
        $header = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
        if ($der === false || strlen($der) !== 48 || !str_starts_with($der, $header)) {
            throw new InvalidArgumentException('The PEM does not hold an Ed25519 private key.');
        }

        return self::fromSeed(substr($der, 16));
    }

    /**
     * From a file holding the base64 seed or an unencrypted PKCS #8 PEM.
     *
     * By default the file must be readable by its owner alone (mode 0600 or
     * stricter): a key that somebody else could read is worse than no key.
     * So the file belongs to the user PHP runs as. Pass $checkPermissions =
     * false on filesystems without POSIX modes, or when access is granted
     * some other way (an ACL, a secrets mount).
     */
    public static function fromFile(string $path, bool $checkPermissions = true): self
    {
        // The mode is read from the open file, not from the path: PHP caches what it learns
        // about a path, and the file checked must be the file read.
        clearstatcache(true, $path);
        $handle = is_file($path) ? @fopen($path, 'rb') : false;
        if ($handle === false) {
            throw new RuntimeException('The key file does not exist or is not readable.');
        }
        try {
            if ($checkPermissions) {
                $stat = fstat($handle);
                if ($stat === false || ($stat['mode'] & 0077) !== 0) {
                    throw new RuntimeException('The key file must not be accessible by group or others (use mode 0600).');
                }
            }
            $content = stream_get_contents($handle);
        } finally {
            fclose($handle);
        }
        if ($content === false) {
            throw new RuntimeException('The key file could not be read.');
        }

        return str_contains($content, '-----BEGIN') ? self::fromPem($content) : self::fromBase64Seed($content);
    }

    public static function generate(): self
    {
        return self::fromSeed(random_bytes(SODIUM_CRYPTO_SIGN_SEEDBYTES));
    }

    /** The raw 32-byte seed. Handle with care. */
    public function seed(): string
    {
        return substr($this->secretKey, 0, SODIUM_CRYPTO_SIGN_SEEDBYTES); // libsodium secret key = seed || public key
    }

    /** The raw 32-byte public key. */
    public function publicKey(): string
    {
        return $this->publicKey;
    }

    /**
     * The public key as a JWK (RFC 8037: kty OKP, crv Ed25519).
     *
     * @return array{kty: string, crv: string, x: string}
     */
    public function jwk(): array
    {
        return ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::base64Url($this->publicKey)];
    }

    /**
     * The JWK SHA-256 Thumbprint (RFC 7638, RFC 8037 appendix A.3), base64url
     * without padding. This is the `keyid` of every signature and the `kid`
     * of the key in the directory.
     */
    public function thumbprint(): string
    {
        $jwk = $this->jwk();
        $canonical = json_encode(
            ['crv' => $jwk['crv'], 'kty' => $jwk['kty'], 'x' => $jwk['x']],
            JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
        );

        return self::base64Url(hash('sha256', $canonical, true));
    }

    /** A detached 64-byte Ed25519 signature of $message. */
    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secretKey);
    }

    /** @internal */
    public static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public function __debugInfo(): array
    {
        return ['thumbprint' => $this->thumbprint()];
    }

    public function __serialize(): array
    {
        throw new \LogicException('A KeyPair holds a private key and is not serializable.');
    }
}
