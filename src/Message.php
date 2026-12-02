<?php

declare(strict_types=1);

namespace Enfiladeguide\WebBotAuth;

use InvalidArgumentException;

/**
 * Builds and signs an RFC 9421 signature base. Shared by {@see Signer} and
 * {@see Directory}.
 *
 * @internal
 */
final class Message
{
    /** The largest Structured Fields integer (RFC 9651 section 3.3.1): fifteen digits. */
    public const MAX_INTEGER = 999_999_999_999_999;

    /**
     * @param array<string, string> $components covered component identifier as written in the
     *                                           component list (for example `"@authority"` or
     *                                           `"signature-agent";key="sig1"`) => its value
     * @param array<string, int|string> $parameters in the order Signature-Input must list them
     *
     * @return array{input: string, signature: string} the member values for the
     *         `Signature-Input` and `Signature` fields, each already prefixed with `label=`
     */
    public static function sign(KeyPair $key, array $components, array $parameters, string $label): array
    {
        if ($components === []) {
            throw new InvalidArgumentException('At least one component must be covered.');
        }
        if (!self::isKey($label)) {
            throw new InvalidArgumentException('The signature label is not a valid Structured Fields key.');
        }

        $list = '(' . implode(' ', array_keys($components)) . ')';
        foreach ($parameters as $name => $value) {
            $list .= ';' . $name . '=' . self::parameter($value);
        }

        $base = '';
        foreach ($components as $identifier => $value) {
            if (preg_match('/[\r\n]/', $value) === 1) {
                throw new InvalidArgumentException('A component value must not contain line breaks.');
            }
            $base .= $identifier . ': ' . $value . "\n";
        }
        $base .= '"@signature-params": ' . $list;

        return [
            'input' => $label . '=' . $list,
            'signature' => $label . '=:' . base64_encode($key->sign($base)) . ':',
        ];
    }

    /** Whether $label is a Structured Fields dictionary key (RFC 9651 section 3.1.2). */
    public static function isKey(string $label): bool
    {
        return preg_match('/^[a-z*][a-z0-9_.*-]*\z/', $label) === 1;
    }

    /** A Structured Fields string item (RFC 9651 section 3.3.3): printable ASCII only. */
    public static function string(string $value): string
    {
        if (preg_match('/^[\x20-\x7e]*\z/', $value) !== 1) {
            throw new InvalidArgumentException('A Structured Fields string holds printable ASCII only.');
        }

        return '"' . strtr($value, ['\\' => '\\\\', '"' => '\\"']) . '"';
    }

    private static function parameter(int|string $value): string
    {
        if (is_string($value)) {
            return self::string($value);
        }
        if ($value < -self::MAX_INTEGER || $value > self::MAX_INTEGER) {
            throw new InvalidArgumentException('A Structured Fields integer has at most fifteen digits.');
        }

        return (string) $value;
    }
}
