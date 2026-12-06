<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract171;

use Axiam\Sdk\AxiamClient;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\TransferException;
use PHPUnit\Framework\TestCase;

/**
 * CONTRACT.md contract 1.71 (§34.15) clauses (d) and (e), on a real TLS 1.3 handshake.
 *
 * (d) A PEM PKCS#8 ECDSA P-384 (MUST) and P-521 (SHOULD) private key loads as a §6.1 client
 * identity and is presented: the local server requires a client certificate under a CA of the
 * same curve and echoes the certificate and the signature it verified.
 * (e) The server's own P-384 / P-521 certificate, under a P-384 / P-521 CA trusted through
 * `customCa`, is verified like any other.
 *
 * The PKI under `tests/Fixtures/ecdsa/` is TEST-ONLY: generated once with `openssl genpkey
 * -algorithm ec -pkeyopt ec_paramgen_curve:P-384|P-521`, CA keys discarded, never used for
 * anything but this test. The server is `openssl s_server -www`, so the whole test is skipped
 * where no `openssl` binary is on the PATH. The request is made with exactly the TLS options
 * {@see AxiamClient} hands Guzzle (`verify` = the customCa path, `cert`/`ssl_key` = the files
 * it materialised from the PEM strings), read back through its test seams.
 */
final class EcdsaClientIdentityTest extends TestCase
{
    private const FIXTURES = __DIR__ . '/../Fixtures/ecdsa';

    /** @var resource|null */
    private $server = null;

    protected function tearDown(): void
    {
        if (\is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
        }
        $this->server = null;
    }

    /** @return iterable<string,array{0:string,1:string,2:string}> curve, OpenSSL curve name, digest */
    public static function curves(): iterable
    {
        yield 'P-384' => ['p384', 'secp384r1', 'SHA384'];
        yield 'P-521' => ['p521', 'secp521r1', 'SHA512'];
    }

    /** @dataProvider curves */
    public function testAnEcdsaPkcs8ClientKeyLoadsAtConstruction(string $curve, string $opensslName): void
    {
        $keyPem = self::fixture("client-{$curve}.key");
        self::assertStringStartsWith('-----BEGIN PRIVATE KEY-----', $keyPem, 'the fixture is PKCS#8');

        $key = openssl_pkey_get_private($keyPem);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertSame(OPENSSL_KEYTYPE_EC, $details['type']);
        self::assertSame($opensslName, $details['ec']['curve_name'] ?? null);

        $client = new AxiamClient(
            'https://localhost',
            'acme',
            customCa: self::FIXTURES . "/ca-{$curve}.crt",
            clientCert: self::fixture("client-{$curve}.crt"),
            clientKey: $keyPem,
        );
        $options = $client->debugClientCertOptions();
        self::assertIsString($options['ssl_key']);
        self::assertSame($keyPem, file_get_contents($options['ssl_key']));
    }

    /** @dataProvider curves */
    public function testTheClientIdentityIsPresentedAndTheServerChainVerified(string $curve, string $opensslName, string $digest): void
    {
        $port = $this->startServer($curve);
        $client = new AxiamClient(
            "https://localhost:{$port}",
            'acme',
            customCa: self::FIXTURES . "/ca-{$curve}.crt",
            clientCert: self::fixture("client-{$curve}.crt"),
            clientKey: self::fixture("client-{$curve}.key"),
        );

        $body = (string) self::http($client)->get("https://localhost:{$port}/")->getBody();

        self::assertStringContainsString('TLSv1.3', $body);
        self::assertStringContainsString('Client certificate', $body, 'the server received the client identity');
        self::assertStringContainsString("axiam-sdk-test-only-client-{$curve}", $body);
        self::assertStringContainsString('Peer signature type: ECDSA', $body, 'the client signed with its EC key');
        self::assertStringContainsString("Peer signing digest: {$digest}", $body);
    }

    /** @dataProvider curves */
    public function testTheServerRefusesTheConnectionWithoutTheClientIdentity(string $curve): void
    {
        $port = $this->startServer($curve);
        $client = new AxiamClient("https://localhost:{$port}", 'acme', customCa: self::FIXTURES . "/ca-{$curve}.crt");

        // TLS 1.3 sends the server's `certificate required` alert after the client's Finished,
        // so cURL reports it on the first read; which Guzzle subtype that becomes differs
        // between Guzzle 7 and 8, so only the common parent is asserted.
        $this->expectException(TransferException::class);
        $this->expectExceptionMessageMatches('/certificate required/i');
        self::http($client)->get("https://localhost:{$port}/");
    }

    public function testAServerChainUnderAnotherCurvesCaIsNotTrusted(): void
    {
        $port = $this->startServer('p521');
        $client = new AxiamClient(
            "https://localhost:{$port}",
            'acme',
            customCa: self::FIXTURES . '/ca-p384.crt',
            clientCert: self::fixture('client-p521.crt'),
            clientKey: self::fixture('client-p521.key'),
        );

        $this->expectException(TransferException::class);
        $this->expectExceptionMessageMatches('/certificate/i');
        self::http($client)->get("https://localhost:{$port}/");
    }

    /** A Guzzle client with exactly the TLS options `$client` gives its own transports. */
    private static function http(AxiamClient $client): Client
    {
        $options = $client->debugClientCertOptions();
        $config = [
            'verify' => $client->debugVerifyOption(),
            'timeout' => 10,
        ];
        if ($options['cert'] !== null && $options['ssl_key'] !== null) {
            $config['cert'] = $options['cert'];
            $config['ssl_key'] = $options['ssl_key'];
        }

        return new Client($config);
    }

    private static function fixture(string $name): string
    {
        $pem = file_get_contents(self::FIXTURES . '/' . $name);
        self::assertIsString($pem);

        return $pem;
    }

    /** Starts `openssl s_server` requiring a client certificate; returns its port. */
    private function startServer(string $curve): int
    {
        $openssl = trim((string) shell_exec('command -v openssl 2>/dev/null'));
        if ($openssl === '') {
            self::markTestSkipped('the openssl binary is required for the local TLS server');
        }
        $dir = self::FIXTURES;
        $process = proc_open(
            [
                $openssl, 's_server', '-accept', '127.0.0.1:0', '-www', '-tls1_3',
                '-Verify', '1', '-verify_return_error',
                '-CAfile', "{$dir}/ca-{$curve}.crt",
                '-cert', "{$dir}/server-{$curve}.crt",
                '-key', "{$dir}/server-{$curve}.key",
            ],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        $this->server = $process;

        stream_set_timeout($pipes[1], 10);
        while (($line = fgets($pipes[1])) !== false) {
            if (preg_match('/^ACCEPT .*:(\d+)\s*$/', $line, $m) === 1) {
                return (int) $m[1];
            }
        }
        self::fail('openssl s_server did not report its port');
    }
}
