<?php

/*
 * Test suite without dependencies: php tests/run.php
 *
 * The vectors come from draft-ietf-webbotauth-httpsig-protocol (appendix E) and from RFC 9421
 * (appendix B.2.6). Both use the Ed25519 test key of RFC 9421 appendix B.1.4, which is public.
 * Ed25519 signatures are deterministic, so output must match the documents byte for byte.
 */

declare(strict_types=1);

use Enfiladeguide\WebBotAuth\Directory;
use Enfiladeguide\WebBotAuth\KeyPair;
use Enfiladeguide\WebBotAuth\Message;
use Enfiladeguide\WebBotAuth\Signer;

require __DIR__ . '/../autoload.php';
require __DIR__ . '/../examples/fetch.php'; // for resolve(); it runs nothing when it is not the script itself

$passed = 0;
$failed = 0;

function check(string $name, bool $condition, string $detail = ''): void
{
    global $passed, $failed;
    if ($condition) {
        $passed++;

        return;
    }
    $failed++;
    echo "FAIL: $name" . ($detail !== '' ? "\n      $detail" : '') . "\n";
}

function same(string $name, mixed $expected, mixed $actual): void
{
    check($name, $expected === $actual, 'expected ' . var_export($expected, true) . "\n      actual   " . var_export($actual, true));
}

function throws(string $name, string $class, callable $fn): void
{
    try {
        $fn();
    } catch (Throwable $e) {
        check($name, $e instanceof $class, 'threw ' . $e::class . ': ' . $e->getMessage());

        return;
    }
    check($name, false, 'nothing was thrown');
}

/** RFC 9421 appendix B.1.4 test-key-ed25519 (public test key, d of the JWK). */
$testSeed = base64_decode(strtr('n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU', '-_', '+/') . '=', true);
$key = KeyPair::fromSeed($testSeed);

// ---------------------------------------------------------------------------------------------
// Key
same('jwk x of the test key', 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs', $key->jwk()['x']);
same('thumbprint of the test key (the keyid of every vector)', 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U', $key->thumbprint());
same('seed round trip', $testSeed, $key->seed());
same('public key is 32 bytes', 32, strlen($key->publicKey()));
same('fromBase64Seed accepts surrounding whitespace', $key->thumbprint(), KeyPair::fromBase64Seed(" \n" . base64_encode($testSeed) . "\n")->thumbprint());
throws('seed too short', InvalidArgumentException::class, fn () => KeyPair::fromSeed(str_repeat('a', 31)));
throws('seed too long', InvalidArgumentException::class, fn () => KeyPair::fromSeed(str_repeat('a', 33)));
throws('seed not base64', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed('not base64 !!!'));
throws('seed base64 of the wrong length', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed(base64_encode('short')));
$b64 = base64_encode($testSeed);
throws('seed with a stray character is rejected, not skipped', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed(substr($b64, 0, 10) . '!' . substr($b64, 10)));
check('two generated keys differ', KeyPair::generate()->thumbprint() !== KeyPair::generate()->thumbprint());
throws('a key is not serializable', LogicException::class, fn () => serialize($key));
ob_start();
var_dump($key);
$dumps = ob_get_clean() . print_r($key, true);
check('var_dump and print_r show the thumbprint', substr_count($dumps, $key->thumbprint()) === 2);
check('var_dump and print_r do not show the key', !str_contains($dumps, 'secretKey') && !str_contains($dumps, $testSeed) && !str_contains($dumps, substr($testSeed, 0, 8)));
throws('seed with whitespace inside refused', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed(substr($b64, 0, 10) . ' ' . substr($b64, 10)));
throws('seed in base64url refused', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed('n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU'));
throws('seed without padding refused', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed(rtrim($b64, '=')));
throws('seed with non-canonical last bits refused', InvalidArgumentException::class, fn () => KeyPair::fromBase64Seed(substr($b64, 0, -2) . 'V='));

// Key material must not travel in stack traces, whatever zend.exception_ignore_args says.
$before = ini_set('zend.exception_ignore_args', '0');
foreach (
    [
        'fromSeed' => fn () => KeyPair::fromSeed('too short to be a seed'),
        'fromBase64Seed' => fn () => KeyPair::fromBase64Seed('not base64 !!!'),
        'fromPem' => fn () => KeyPair::fromPem('not a PEM'),
    ] as $method => $call
) {
    try {
        $call();
        check("$method throws", false);
    } catch (InvalidArgumentException $e) {
        $frames = array_values(array_filter($e->getTrace(), static fn (array $f): bool => ($f['function'] ?? '') === $method));
        check("$method keeps its argument out of the trace", $frames !== [] && ($frames[0]['args'][0] ?? null) instanceof SensitiveParameterValue && $e->getPrevious() === null);
    }
}
ini_set('zend.exception_ignore_args', (string) $before);

$dir = sys_get_temp_dir() . '/wba-test-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$file = $dir . '/key';
file_put_contents($file, base64_encode($testSeed));
chmod($file, 0600);
same('fromFile with mode 0600', $key->thumbprint(), KeyPair::fromFile($file)->thumbprint());
chmod($file, 0640);
throws('fromFile refuses a group-readable key', RuntimeException::class, fn () => KeyPair::fromFile($file));
chmod($file, 0604);
throws('fromFile refuses a world-readable key', RuntimeException::class, fn () => KeyPair::fromFile($file));
same('fromFile can skip the mode check', $key->thumbprint(), KeyPair::fromFile($file, false)->thumbprint());
// The mode is changed by another process, so what PHP remembers about the file is stale.
chmod($file, 0600);
clearstatcache();
same('the mode PHP remembers is 0600', 0600, fileperms($file) & 0777);
proc_close(proc_open([PHP_BINARY, '-r', 'chmod($argv[1], 0640);', $file], [], $pipes));
throws('fromFile checks the file itself, not the mode PHP remembers', RuntimeException::class, fn () => KeyPair::fromFile($file));
throws('fromFile on a missing file', RuntimeException::class, fn () => KeyPair::fromFile($dir . '/missing'));
throws('fromFile on a directory', RuntimeException::class, fn () => KeyPair::fromFile($dir));

// The same key as RFC 9421 appendix B.1.4 prints it: unencrypted PKCS #8 in PEM.
$testPem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n-----END PRIVATE KEY-----\n";
same('fromPem reads the RFC 9421 test key', $key->thumbprint(), KeyPair::fromPem($testPem)->thumbprint());
same('fromPem gives the same seed', $testSeed, KeyPair::fromPem($testPem)->seed());
same('fromPem accepts CRLF and no final newline', $key->thumbprint(), KeyPair::fromPem(rtrim(str_replace("\n", "\r\n", $testPem)))->thumbprint());
file_put_contents($file, $testPem);
chmod($file, 0600);
same('fromFile reads a PEM file', $key->thumbprint(), KeyPair::fromFile($file)->thumbprint());
throws('fromPem refuses a public key', InvalidArgumentException::class, fn () => KeyPair::fromPem("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n-----END PUBLIC KEY-----\n"));
throws('fromPem refuses an encrypted key', InvalidArgumentException::class, fn () => KeyPair::fromPem(str_replace('PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', $testPem)));
// An X25519 key has the same length and differs in one byte of the algorithm identifier (1.3.101.110).
$x25519 = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20" . $testSeed;
throws('fromPem refuses a key of another algorithm', InvalidArgumentException::class, fn () => KeyPair::fromPem("-----BEGIN PRIVATE KEY-----\n" . base64_encode($x25519) . "\n-----END PRIVATE KEY-----\n"));
throws('fromPem refuses a truncated key', InvalidArgumentException::class, fn () => KeyPair::fromPem("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9q\n-----END PRIVATE KEY-----\n"));
throws('fromPem refuses text before the key', InvalidArgumentException::class, fn () => KeyPair::fromPem("x\n" . $testPem));
throws('fromPem refuses text after the key', InvalidArgumentException::class, fn () => KeyPair::fromPem($testPem . "x\n"));
throws('fromPem refuses bytes after the seed', InvalidArgumentException::class, fn () => KeyPair::fromPem("-----BEGIN PRIVATE KEY-----\n" . base64_encode(base64_decode('MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF') . "\0") . "\n-----END PRIVATE KEY-----\n"));
unlink($file);
rmdir($dir);

// ---------------------------------------------------------------------------------------------
// Signature base: RFC 9421 appendix B.2.6 (an Ed25519 signature over a method, a path, an
// authority and three fields), byte for byte. This exercises the signing core with the values
// of the RFC; how Signer derives a method, a path and a query from a URL is tested further down.
same(
    'RFC 9421 B.2.6',
    [
        'input' => 'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
        'signature' => 'sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:',
    ],
    Message::sign(
        $key,
        [
            '"date"' => 'Tue, 20 Apr 2021 02:07:55 GMT',
            '"@method"' => 'POST',
            '"@path"' => '/foo',
            '"@authority"' => 'example.com',
            '"content-type"' => 'application/json',
            '"content-length"' => '18',
        ],
        ['created' => 1618884473, 'keyid' => 'test-key-ed25519'],
        'sig-b26',
    ),
);

// ---------------------------------------------------------------------------------------------
// Request signature: draft appendix E.2.1, as published in draft-ietf-webbotauth-httpsig-protocol-01
// (Signature-Agent is the bare origin) and as in the editor's copy of 2 December 2026
// (Signature-Agent is the directory URL).
$nonce = 'n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==';
$lifetime = 4889289600 - 1735689600;
$inputTail = ';created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="' . $nonce . '";tag="web-bot-auth"';

$origin = (new Signer($key, 'https://signature-agent.test', $lifetime, 'sig2'))->headers('https://example.com/', 'GET', 1735689600, $nonce);
same('E.2.1 (-01 text) Signature-Agent', 'sig2="https://signature-agent.test"', $origin['Signature-Agent']);
same('E.2.1 (-01 text) Signature-Input', 'sig2=("@authority" "signature-agent";key="sig2")' . $inputTail, $origin['Signature-Input']);
same('E.2.1 (-01 text) Signature', 'sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:', $origin['Signature']);

$url = 'https://signature-agent.test/.well-known/http-message-signatures-directory';
$direct = (new Signer($key, $url, $lifetime, 'sig2'))->headers('https://example.com/', 'GET', 1735689600, $nonce);
same('E.2.1 (editor copy) Signature-Agent', 'sig2="' . $url . '"', $direct['Signature-Agent']);
same('E.2.1 (editor copy) Signature-Input', 'sig2=("@authority" "signature-agent";key="sig2")' . $inputTail, $direct['Signature-Input']);
same('E.2.1 (editor copy) Signature', 'sig2=:K/yVRxeBAr93LLpXNu+7VJysBLJzHbx5ei/qkTDFY2qm0ogzJaAWn0p8j/7NoG3VpFpBehIHOGDkczVCm2epDw==:', $direct['Signature']);

same('path, query and method do not change the signature', $direct, (new Signer($key, $url, $lifetime, 'sig2'))->headers('https://example.com/a/b?c=d', 'GET', 1735689600, $nonce));
check('another authority changes the signature', $direct['Signature'] !== (new Signer($key, $url, $lifetime, 'sig2'))->headers('https://example.org/', 'GET', 1735689600, $nonce)['Signature']);

// A second, independent construction of the signature base, verified with libsodium.
$verify = function (array $h, string $authority, string $agentValue) use ($key): bool {
    if (preg_match('/^sig1=(\(.*\);created=\d+;.*)$/', $h['Signature-Input'], $m) !== 1) {
        return false;
    }
    $base = "\"@authority\": $authority\n\"signature-agent\";key=\"sig1\": \"$agentValue\"\n\"@signature-params\": " . $m[1];
    if (preg_match('/^sig1=:([A-Za-z0-9+\/=]+):$/', $h['Signature'], $s) !== 1) {
        return false;
    }

    return sodium_crypto_sign_verify_detached(base64_decode($s[1], true), $base, $key->publicKey());
};
$agent = 'https://bot.example/.well-known/http-message-signatures-directory';
$signer = new Signer($key, $agent, 300);
foreach (
    [
        ['https://Example.COM/x', 'example.com'],
        ['https://example.com:443/x', 'example.com'],
        ['https://example.com:8443/x', 'example.com:8443'],
        ['http://example.com:80/x', 'example.com'],
        ['http://example.com:8080/x', 'example.com:8080'],
        ['https://user:pw@example.com/x', 'example.com'],
        ['https://[2001:DB8::1]/x', '[2001:db8::1]'],
        ['https://[2001:db8::1]:8443/x', '[2001:db8::1]:8443'],
        ['https://xn--bcher-kva.example/', 'xn--bcher-kva.example'],
        ['https://example.com./', 'example.com.'],
    ] as [$requestUrl, $authority]
) {
    same("authority of $requestUrl", $authority, Signer::authority($requestUrl));
    check("signature for $requestUrl verifies", $verify($signer->headers($requestUrl), $authority, $agent));
}

$one = $signer->headers('https://example.com/', 'GET', 1000);
$two = $signer->headers('https://example.com/', 'GET', 1000);
check('every call has a fresh nonce', $one['Signature-Input'] !== $two['Signature-Input']);
check('nonce is 64 random bytes', preg_match('/nonce="([A-Za-z0-9+\/=]+)"/', $one['Signature-Input'], $n) === 1 && strlen((string) base64_decode($n[1], true)) === 64);
check('expires = created + lifetime', str_contains($one['Signature-Input'], ';created=1000;') && str_contains($one['Signature-Input'], ';expires=1300;'));
$now = time();
$live = $signer->headers('https://example.com/');
preg_match('/;created=(\d+);/', $live['Signature-Input'], $c);
check('created defaults to now', abs((int) $c[1] - $now) <= 2);
$fixed = $signer->headers('https://example.com/', 'GET', 1000, 'fixed-nonce');
same('headerLines', ['Signature-Agent: ' . $fixed['Signature-Agent'], 'Signature-Input: ' . $fixed['Signature-Input'], 'Signature: ' . $fixed['Signature']], $signer->headerLines('https://example.com/', 'GET', 1000, 'fixed-nonce'));

throws('a Structured Fields integer of sixteen digits is refused', InvalidArgumentException::class, fn () => Message::sign($key, ['"@authority"' => 'example.com'], ['created' => 1_000_000_000_000_000], 'sig1'));
same('Structured Fields string escapes quote and backslash', '"a\\"b\\\\c"', Message::string('a"b\\c'));
throws('Structured Fields string refuses a trailing newline', InvalidArgumentException::class, fn () => Message::string("a\n"));
throws('Structured Fields string refuses non-ASCII', InvalidArgumentException::class, fn () => Message::string("caf\u{e9}"));
foreach (
    [
        'a quote' => 'https://bot.example/a"b',
        'userinfo' => 'https://user@bot.example/',
        'a fragment' => 'https://bot.example/keys#x',
        'a broken percent escape' => 'https://bot.example/%zz',
        'an empty host label' => 'https://bot..example/',
        'a port that is not a number' => 'https://bot.example:8x/',
        'an upper-case scheme' => 'HTTPS://bot.example/',
    ] as $what => $bad
) {
    throws("Signature-Agent with $what refused", InvalidArgumentException::class, fn () => new Signer($key, $bad, 300));
}
same('Signature-Agent with a port and a query is sent as given', 'sig1="https://bot.example:8443/keys?set=1"', (new Signer($key, 'https://bot.example:8443/keys?set=1'))->headers('https://example.com/', 'GET', 1, 'n')['Signature-Agent']);
throws('http Signature-Agent refused', InvalidArgumentException::class, fn () => new Signer($key, 'http://bot.example/', 300));
throws('relative Signature-Agent refused', InvalidArgumentException::class, fn () => new Signer($key, '/.well-known/x', 300));
throws('Signature-Agent with a space refused', InvalidArgumentException::class, fn () => new Signer($key, 'https://bot.example/a b', 300));
throws('Signature-Agent with a line break refused', InvalidArgumentException::class, fn () => new Signer($key, "https://bot.example/\n", 300));
throws('zero lifetime refused', InvalidArgumentException::class, fn () => new Signer($key, $agent, 0));
throws('label with a trailing newline refused', InvalidArgumentException::class, fn () => new Signer($key, $agent, 300, "sig1\n"));
throws('bad label refused', InvalidArgumentException::class, fn () => new Signer($key, $agent, 300, 'Sig 1'));
throws('negative created refused', InvalidArgumentException::class, fn () => $signer->headers('https://example.com/', 'GET', -1));
throws('ftp URL refused', InvalidArgumentException::class, fn () => $signer->headers('ftp://example.com/'));
throws('no scheme refused', InvalidArgumentException::class, fn () => $signer->headers('example.com/'));
throws('no host refused', InvalidArgumentException::class, fn () => $signer->headers('https:///path'));
throws('host with a space refused', InvalidArgumentException::class, fn () => $signer->headers('https://exa mple.com/'));
throws('non-ASCII host refused', InvalidArgumentException::class, fn () => $signer->headers("https://b\u{fc}cher.example/"));
throws('port out of range refused', InvalidArgumentException::class, fn () => $signer->headers('https://example.com:99999/'));
// What PHP's parse_url() would quietly turn into another host or port.
foreach (
    [
        'a trailing newline' => "https://example.com\n",
        'a trailing CRLF' => "https://example.com\r\n",
        'a tab in the host' => "https://exa\tmple.com/",
        'a NUL in the host' => "https://example.com\0.evil.test/",
        'a header smuggled into the host' => "https://a.example\r\nX-Injected: 1/",
        'a port with a letter' => 'https://example.com:8x/',
        'a port after a space' => 'https://example.com: 80/',
        'a default port with a letter' => 'https://example.com:443x/',
        'an empty port' => 'https://example.com:/',
        'an empty host label' => 'https://a..example/',
        'a leading dot' => 'https://.example.com/',
        'a hexadecimal IPv4 address' => 'https://0x7f.1/',
        'a short IPv4 address' => 'https://127.1/',
        'an IPv4 address as one hexadecimal number' => 'https://0x7f000001/',
        'an IPv4 address with a leading zero' => 'https://127.0.0.01/',
        'a broken IPv6 address' => 'https://[:::::::::::]/',
        'an IPv4 address in brackets' => 'https://[127.0.0.1]/',
    ] as $what => $bad
) {
    throws("URL with $what refused", InvalidArgumentException::class, fn () => $signer->headers($bad));
}
same('IPv4 authority', '127.0.0.1:8080', Signer::authority('http://127.0.0.1:8080/'));
same('the host is what follows the last @, as clients read it', 'example.com', Signer::authority('https://a@b@example.com/'));
same('IPv6 loopback authority', '[::1]', Signer::authority('https://[::1]/'));
same('a host name may hold an underscore', 'my_host.example', Signer::authority('https://my_host.example/'));
throws('a lifetime no Structured Fields integer can carry is refused', InvalidArgumentException::class, fn () => new Signer($key, $agent, PHP_INT_MAX));
throws('a created no Structured Fields integer can carry is refused', InvalidArgumentException::class, fn () => $signer->headers('https://example.com/', 'GET', PHP_INT_MAX));

// ---------------------------------------------------------------------------------------------
// Narrower signatures: method, path and query covered as well.
$narrow = new Signer($key, $agent, 60, 'sig1', [Signer::METHOD, Signer::PATH, Signer::QUERY]);
// The same independent check as above, with the base built here from the expected values.
$verifyNarrow = function (array $h, array $lines) use ($key): bool {
    if (preg_match('/^sig1=(\(.*\);created=\d+;.*)$/', $h['Signature-Input'], $m) !== 1 || preg_match('/^sig1=:([A-Za-z0-9+\/=]+):$/', $h['Signature'], $s) !== 1) {
        return false;
    }

    return sodium_crypto_sign_verify_detached(base64_decode($s[1], true), implode("\n", $lines) . "\n\"@signature-params\": " . $m[1], $key->publicKey());
};
$h = $narrow->headers('https://Example.com/a/b%20c?x=1&y=%C3%A9#frag', 'POST', 1000, 'n');
same(
    'covered components, in the order of the draft example',
    'sig1=("@method" "@authority" "@path" "@query" "signature-agent";key="sig1");created=1000;keyid="' . $key->thumbprint() . '";alg="ed25519";expires=1060;nonce="n";tag="web-bot-auth"',
    $h['Signature-Input'],
);
check('method, path and query are signed as sent, the fragment is not', $verifyNarrow($h, [
    '"@method": POST',
    '"@authority": example.com',
    '"@path": /a/b%20c',
    '"@query": ?x=1&y=%C3%A9',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
check('an empty path is signed as / and an absent query as ?', $verifyNarrow($narrow->headers('https://example.com', 'GET', 1000, 'n'), [
    '"@method": GET',
    '"@authority": example.com',
    '"@path": /',
    '"@query": ?',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
check('a query without a path', $verifyNarrow($narrow->headers('https://example.com?a=b', 'GET', 1000, 'n'), [
    '"@method": GET',
    '"@authority": example.com',
    '"@path": /',
    '"@query": ?a=b',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
check('userinfo and port stay out of the path', $verifyNarrow($narrow->headers('https://u:p@example.com:8443/x?y', 'GET', 1000, 'n'), [
    '"@method": GET',
    '"@authority": example.com:8443',
    '"@path": /x',
    '"@query": ?y',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
$pathOnly = new Signer($key, $agent, 60, 'sig1', [Signer::PATH, Signer::PATH]);
same('one component alone, listed once', 'sig1=("@authority" "@path" "signature-agent";key="sig1");created=1000;', substr($pathOnly->headers('https://example.com/a?b', 'GET', 1000, 'n')['Signature-Input'], 0, 70));
same('a query does not change a signature that covers the path only', $pathOnly->headers('https://example.com/a?b', 'GET', 1000, 'n'), $pathOnly->headers('https://example.com/a?c', 'DELETE', 1000, 'n'));
foreach ([['another method', 'https://example.com/a?b', 'HEAD'], ['another path', 'https://example.com/A?b', 'GET'], ['another query', 'https://example.com/a?c', 'GET']] as [$what, $otherUrl, $otherMethod]) {
    check("$what changes a narrow signature", $narrow->headers('https://example.com/a?b', 'GET', 1000, 'n')['Signature'] !== $narrow->headers($otherUrl, $otherMethod, 1000, 'n')['Signature']);
}
same('the method is signed as given, not upper-cased', false, $narrow->headers('https://example.com/', 'get', 1000, 'n')['Signature'] === $narrow->headers('https://example.com/', 'GET', 1000, 'n')['Signature']);
throws('unknown component refused', InvalidArgumentException::class, fn () => new Signer($key, $agent, 60, 'sig1', ['@target-uri']));
throws('method with a space refused', InvalidArgumentException::class, fn () => $narrow->headers('https://example.com/', 'GET /'));
throws('empty method refused', InvalidArgumentException::class, fn () => $narrow->headers('https://example.com/', ''));
throws('method with a line break refused', InvalidArgumentException::class, fn () => $narrow->headers('https://example.com/', "GET\n"));
throws('path with a space refused when covered', InvalidArgumentException::class, fn () => $narrow->headers('https://example.com/a b'));
throws('non-ASCII path refused when covered', InvalidArgumentException::class, fn () => $narrow->headers("https://example.com/caf\u{e9}"));
throws('non-ASCII query refused when covered', InvalidArgumentException::class, fn () => $narrow->headers("https://example.com/?q=caf\u{e9}"));
throws('URL with a trailing newline refused when covered', InvalidArgumentException::class, fn () => $narrow->headers("https://example.com/a\n"));
foreach (['/a/../b', '/a/./b', '/a/..', '/.', '/a/%2e%2e/b', '/a/%2E/b', '/a/.%2e/b'] as $dots) {
    throws("dot segments refused when the path is covered: $dots", InvalidArgumentException::class, fn () => $narrow->headers('https://example.com' . $dots));
}
check('dots inside a segment are fine', $verifyNarrow($narrow->headers('https://example.com/a/..b/.well-known/c.d?..', 'GET', 1000, 'n'), [
    '"@method": GET',
    '"@authority": example.com',
    '"@path": /a/..b/.well-known/c.d',
    '"@query": ?..',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
foreach (['/a"b', '/<x>', '/a\\b', '/a^b', '/a{b}', '/a|b', '/a`b', '/a%', '/a%zz', '/a%2'] as $raw) {
    throws("a path a client would rewrite is refused when covered: $raw", InvalidArgumentException::class, fn () => $narrow->headers('https://example.com' . $raw));
}
foreach (['a[]=1', 'a="b"', 'a=<b>', 'a=%', 'a=%g0', 'a=b c'] as $raw) {
    throws("a query a client would rewrite is refused when covered: $raw", InvalidArgumentException::class, fn () => $narrow->headers('https://example.com/?' . $raw));
}
check('every character RFC 3986 allows is signed as it is', $verifyNarrow($narrow->headers("https://example.com/a-._~!$&'()*+,;=:@%5B/b?c-._~!$&'()*+,;=:@/?%5D", 'GET', 1000, 'n'), [
    '"@method": GET',
    '"@authority": example.com',
    "\"@path\": /a-._~!$&'()*+,;=:@%5B/b",
    "\"@query\": ?c-._~!$&'()*+,;=:@/?%5D",
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
check('a query that is not covered is not judged', $verifyNarrow($pathOnly->headers('https://example.com/a?b[]=1 2', 'GET', 1000, 'n'), [
    '"@authority": example.com',
    '"@path": /a',
    '"signature-agent";key="sig1": "' . $agent . '"',
]));
check('the minimum signature takes any path and query, since it signs neither', $verify($signer->headers('https://example.com/a/../b c?d[]="e"'), 'example.com', $agent));

// ---------------------------------------------------------------------------------------------
// Signed directory response: draft appendix E.2.3.
$directory = new Directory($key, ['signature-agent.test']);
$response = $directory->respond('signature-agent.test', 4889289600 - 1735689600, 1735689600);
same(
    'E.2.3 body, byte for byte',
    '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}',
    $response->body,
);
same('E.2.3 Content-Digest', 'sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:', $response->headers['Content-Digest']);
same(
    'E.2.3 Signature-Input',
    'binding=("@authority";req "content-digest");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="http-message-signatures-directory"',
    $response->headers['Signature-Input'],
);
same('E.2.3 Signature', 'binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:', $response->headers['Signature']);
same('media type', 'application/http-message-signatures-directory+json', $response->headers['Content-Type']);
same('no trailing newline', '}', substr($response->body, -1));
same('body is valid JWKS', ['keys' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => $key->thumbprint(), 'x' => $key->jwk()['x'], 'use' => 'sig']]], json_decode($response->body, true));
same('Content-Digest matches the body', 'sha-256=:' . base64_encode(hash('sha256', $response->body, true)) . ':', $response->headers['Content-Digest']);
same('headerLines', array_map(static fn ($n, $v) => "$n: $v", array_keys($response->headers), $response->headers), $response->headerLines());

preg_match('/;created=(\d+);expires=(\d+);/', $directory->respond('signature-agent.test', created: 7000)->headers['Signature-Input'], $dl);
same('directory signature lasts a day by default', ['7000', '93400'], [$dl[1], $dl[2]]);
same('Host header is normalized', $response->headers['Signature'], $directory->respond('SIGNATURE-AGENT.test:443', 4889289600 - 1735689600, 1735689600)->headers['Signature']);
throws('other host gets no signature', UnexpectedValueException::class, fn () => $directory->respond('evil.example', created: 1735689600));
throws('same host, other port gets no signature', UnexpectedValueException::class, fn () => $directory->respond('signature-agent.test:8443', created: 1735689600));
throws('garbage Host header', UnexpectedValueException::class, fn () => $directory->respond("signature-agent.test\r\nX: y", created: 1735689600));
throws('Host header with a trailing newline', UnexpectedValueException::class, fn () => $directory->respond("signature-agent.test\n", created: 1735689600));
throws('Host header with a path', UnexpectedValueException::class, fn () => $directory->respond('signature-agent.test/x', created: 1735689600));
throws('Host header with userinfo', UnexpectedValueException::class, fn () => $directory->respond('a@signature-agent.test', created: 1735689600));
throws('empty Host header', UnexpectedValueException::class, fn () => $directory->respond('', created: 1735689600));
throws('no authorities', InvalidArgumentException::class, fn () => new Directory($key, []));
throws('zero lifetime', InvalidArgumentException::class, fn () => $directory->respond('signature-agent.test', 0));
$multi = new Directory($key, ['example.com', 'www.example.com:8443']);
$forA = $multi->respond('example.com', 100, 5000);
$forB = $multi->respond('www.example.com:8443', 100, 5000);
check('several authorities: the same key set, a signature of its own for each host', $forA->body === $forB->body && $forA->headers['Signature'] !== $forB->headers['Signature']);
throws('negative created refused', InvalidArgumentException::class, fn () => $directory->respond('signature-agent.test', created: -5));
throws('a lifetime no Structured Fields integer can carry is refused', InvalidArgumentException::class, fn () => $directory->respond('signature-agent.test', PHP_INT_MAX));
throws('an authority that is not a string', InvalidArgumentException::class, fn () => new Directory($key, [8443]));
throws('an authority with an empty label', InvalidArgumentException::class, fn () => new Directory($key, ['a..example']));
check('directory signature verifies for the requested authority', (function () use ($key, $multi): bool {
    $r = $multi->respond('www.example.com:8443', 100, 5000);
    preg_match('/^binding=(\(.*\);created=\d+;.*)$/', $r->headers['Signature-Input'], $m);
    preg_match('/^binding=:(.*):$/', $r->headers['Signature'], $s);
    $base = "\"@authority\";req: www.example.com:8443\n\"content-digest\": " . $r->headers['Content-Digest'] . "\n\"@signature-params\": " . $m[1];

    return sodium_crypto_sign_verify_detached(base64_decode($s[1], true), $base, $key->publicKey());
})());


// Two keys published together, as during a key replacement: one signature per key.
$second = KeyPair::fromSeed(hash('sha256', 'second test key', true));
$both = new Directory([$second, $key], ['signature-agent.test']);
$r = $both->respond('signature-agent.test', 100, 5000);
same('both keys are listed, in the order given', [$second->thumbprint(), $key->thumbprint()], array_column(json_decode($r->body, true)['keys'], 'kid'));
$inputs = explode(', ', $r->headers['Signature-Input']);
$signatures = explode(', ', $r->headers['Signature']);
same('two signatures', [2, 2], [count($inputs), count($signatures)]);
foreach ([$second, $key] as $i => $k) {
    $tail = '("@authority";req "content-digest");created=5000;expires=5100;keyid="' . $k->thumbprint() . '";tag="http-message-signatures-directory"';
    same("signature $i is labelled binding$i and names its key", "binding$i=$tail", $inputs[$i]);
    $base = "\"@authority\";req: signature-agent.test\n\"content-digest\": " . $r->headers['Content-Digest'] . "\n\"@signature-params\": " . $tail;
    check("signature $i verifies with its own key", preg_match("/^binding$i=:(.*):\$/", $signatures[$i], $sm) === 1 && sodium_crypto_sign_verify_detached(base64_decode($sm[1], true), $base, $k->publicKey()));
}
same('Content-Digest covers the two-key body', 'sha-256=:' . base64_encode(hash('sha256', $r->body, true)) . ':', $r->headers['Content-Digest']);
$single = (new Directory([$key], ['signature-agent.test']))->respond('signature-agent.test', 4889289600 - 1735689600, 1735689600);
same('a list of one key equals a single key', [$response->body, $response->headers], [$single->body, $single->headers]);
throws('no keys', InvalidArgumentException::class, fn () => new Directory([], ['signature-agent.test']));
throws('the same key twice', InvalidArgumentException::class, fn () => new Directory([$key, KeyPair::fromSeed($testSeed)], ['signature-agent.test']));
throws('something that is not a key', InvalidArgumentException::class, fn () => new Directory([$key, 'key'], ['signature-agent.test']));

// ---------------------------------------------------------------------------------------------
// bin/web-bot-auth-generate-key
$run = static function (array $arguments): array {
    $process = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../bin/web-bot-auth-generate-key'], $arguments), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);

    return [proc_close($process), (string) $out, (string) $err];
};
$dir = sys_get_temp_dir() . '/wba-test-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$previous = umask(0);
[$code, $out, $err] = $run([$dir . '/key', 'Bot.Example:443']);
umask($previous);
$written = (string) file_get_contents($dir . '/key');
$made = KeyPair::fromFile($dir . '/key');
same('generate-key succeeds', [0, ''], [$code, $err]);
same('the key file is mode 0600 whatever the umask', 0600, fileperms($dir . '/key') & 0777);
check('the output names the key and never the seed', str_contains($out, 'keyid:      ' . $made->thumbprint() . "\n") && str_contains($out, '"x":"' . $made->jwk()['x'] . '"') && !str_contains($out, trim($written)));
check('the Signature-Agent URL is built from the normalized host', str_contains($out, "Signature-Agent URL: https://bot.example/.well-known/http-message-signatures-directory\n"));
[$code, $out, $err] = $run([$dir . '/key']);
check('an existing file is not overwritten', $code === 1 && $out === '' && file_get_contents($dir . '/key') === $written);
symlink($dir . '/elsewhere', $dir . '/link');
[$code] = $run([$dir . '/link']);
check('a dangling symbolic link is not followed', $code === 1 && !file_exists($dir . '/elsewhere'));
[$code, $out] = $run([$dir . '/other', 'evil.example/x?"<>']);
check('a host that is not a host is refused before anything is written', $code === 2 && $out === '' && !file_exists($dir . '/other'));
same('no arguments: usage on stderr, exit 2', [2, ''], array_slice($run([]), 0, 2));
same('too many arguments: exit 2', 2, $run([$dir . '/other', 'bot.example', 'extra'])[0]);
[$code, $out, $err] = $run(['--help']);
check('--help: usage on stdout, exit 0', $code === 0 && str_starts_with($out, 'Usage: ') && $err === '');
unlink($dir . '/link');
unlink($dir . '/key');
rmdir($dir);

// ---------------------------------------------------------------------------------------------
// examples/fetch.php: resolving a Location (RFC 3986 section 5.4, base http://a/b/c/d;p?q).
foreach (
    [
        'g' => 'http://a/b/c/g', './g' => 'http://a/b/c/g', 'g/' => 'http://a/b/c/g/', '/g' => 'http://a/g', '//g' => 'http://g',
        '?y' => 'http://a/b/c/d;p?y', 'g?y' => 'http://a/b/c/g?y', '#s' => 'http://a/b/c/d;p?q', 'g?y#s' => 'http://a/b/c/g?y',
        '' => 'http://a/b/c/d;p?q', '.' => 'http://a/b/c/', '..' => 'http://a/b/', '../g' => 'http://a/b/g', '../..' => 'http://a/',
        '../../../g' => 'http://a/g', '/../g' => 'http://a/g', 'g..' => 'http://a/b/c/g..', './g/.' => 'http://a/b/c/g/',
        'g/../h' => 'http://a/b/c/h', 'g?y/../x' => 'http://a/b/c/g?y/../x', 'https://b/x/../y?z' => 'https://b/y?z',
    ] as $location => $expected
) {
    same('resolve("' . $location . '")', $expected, resolve('http://a/b/c/d;p?q', (string) $location));
}
same('resolve against a URL without a path', 'https://a/g', resolve('https://a', 'g'));

echo "\n$passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
