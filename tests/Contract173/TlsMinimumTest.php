<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract173;

use Axiam\Sdk\Amqp\AmqpsConnection;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Reactor\AmqpLibReactorTransport;
use GuzzleHttp\Exception\ConnectException;
use PHPUnit\Framework\TestCase;

/**
 * CONTRACT.md §6.3 (contract 1.73) — TLS 1.3 minimum, rule 5: against a local server trusted
 * through `customCa`, a server capped at TLS 1.2 is refused and a TLS 1.3 server succeeds, on
 * every transport this SDK builds that can be pointed at a local endpoint — REST (with and
 * without a §6.1 client identity; JWKS and discovery fetches ride the same Guzzle clients) and
 * AMQP (the reactor's connection and the one {@see AmqpsConnection::open()} gives the §8
 * consumer and authz transport). Rule 2 is checked as in the §6.2 test: the process-wide TLS
 * state is the same before and after.
 *
 * gRPC is not here: `ext-grpc` has no minimum-version setting, which the README records.
 *
 * The server is `tests/Contract170/pq_tls_server/main.go` run with `-tls 1.2` or `-tls 1.3`,
 * built at test time with Go >= 1.24; its `HANDSHAKE OK` / `HANDSHAKE FAIL` line is the
 * verdict for AMQP, whose client cannot tell a refused handshake from the AMQP protocol the
 * server does not speak. It writes only its own throwaway certificate; no key is committed.
 */
final class TlsMinimumTest extends TestCase
{
    /** The built test server; empty when none could be built. */
    private static string $serverBinary = '';

    /** Why no server could be built. */
    private static string $skipReason = '';

    /** Scratch directory for the binary and the certificates the servers write. */
    private static ?string $dir = null;

    /** @var list<array{process: resource, stdout: resource}> */
    private array $servers = [];

    public static function setUpBeforeClass(): void
    {
        $go = trim((string) shell_exec('command -v go 2>/dev/null'));
        if ($go === '') {
            self::$skipReason = 'no Go toolchain on the PATH to build the TLS test server (Go >= 1.24 needed)';

            return;
        }
        $version = (string) shell_exec(escapeshellarg($go) . ' env GOVERSION 2>/dev/null');
        if (preg_match('/go(\d+\.\d+)/', $version, $m) !== 1 || version_compare($m[1], '1.24', '<')) {
            self::$skipReason = 'Go ' . trim($version) . ' cannot build the TLS test server; Go >= 1.24 is needed';

            return;
        }

        $dir = sys_get_temp_dir() . '/axiam-tls13-' . bin2hex(random_bytes(8));
        if (!mkdir($dir, 0700)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        self::$dir = $dir;

        $process = proc_open(
            [$go, 'build', '-o', "{$dir}/tls_server", \dirname(__DIR__) . '/Contract170/pq_tls_server/main.go'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        if (!\is_resource($process)) {
            throw new \RuntimeException('cannot run go build');
        }
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        $err = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($process) !== 0) {
            self::$skipReason = 'go build of the test server failed: ' . trim($err);

            return;
        }
        self::$serverBinary = "{$dir}/tls_server";
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$dir !== null) {
            foreach (glob(self::$dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir(self::$dir);
            self::$dir = null;
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->servers as $server) {
            proc_terminate($server['process']);
            fclose($server['stdout']);
            proc_close($server['process']);
        }
        $this->servers = [];
    }

    // ------------------------------------------------------------------
    // REST
    // ------------------------------------------------------------------

    public function testRestRefusesATls12OnlyServerAndChangesNoGlobalState(): void
    {
        $before = self::globalTlsState();
        [$port, $ca] = $this->startServer('1.2');

        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);
        $error = self::restCall($client);

        self::assertTrue(self::connectionFailed($error), 'a TLS 1.2-only server was reached over REST');
        self::assertMatchesRegularExpression('/protocol version/i', self::messages($error), 'the error names the protocol version');
        self::assertSame('HANDSHAKE FAIL', $this->handshake());
        self::assertSame($before, self::globalTlsState());
    }

    public function testRestReachesATls13Server(): void
    {
        [$port, $ca] = $this->startServer('1.3');

        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);

        self::assertFalse(self::connectionFailed(self::restCall($client)));
        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    public function testRestWithAClientIdentityRefusesATls12OnlyServer(): void
    {
        [$port, $ca] = $this->startServer('1.2');
        [$cert, $key] = self::clientIdentity();

        $client = new AxiamClient(
            "https://127.0.0.1:{$port}",
            'acme',
            customCa: $ca,
            retryEnabled: false,
            clientCert: $cert,
            clientKey: $key,
        );

        self::assertTrue(self::connectionFailed(self::restCall($client)), 'a TLS 1.2-only server was reached over mTLS');
        self::assertSame('HANDSHAKE FAIL', $this->handshake());
    }

    public function testRestWithAClientIdentityReachesATls13Server(): void
    {
        [$port, $ca] = $this->startServer('1.3');
        [$cert, $key] = self::clientIdentity();

        $client = new AxiamClient(
            "https://127.0.0.1:{$port}",
            'acme',
            customCa: $ca,
            retryEnabled: false,
            clientCert: $cert,
            clientKey: $key,
        );

        self::assertFalse(self::connectionFailed(self::restCall($client)));
        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    // ------------------------------------------------------------------
    // AMQP
    // ------------------------------------------------------------------

    public function testTheReactorConnectionRefusesATls12OnlyBroker(): void
    {
        $before = self::globalTlsState();
        [$port, $ca] = $this->startServer('1.2');

        self::amqpConnect(static fn () => AmqpLibReactorTransport::connect("amqps://guest:guest@127.0.0.1:{$port}/", $ca));

        self::assertSame('HANDSHAKE FAIL', $this->handshake());
        self::assertSame($before, self::globalTlsState());
    }

    public function testTheReactorConnectionReachesATls13Broker(): void
    {
        [$port, $ca] = $this->startServer('1.3');

        self::amqpConnect(static fn () => AmqpLibReactorTransport::connect("amqps://guest:guest@127.0.0.1:{$port}/", $ca));

        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    public function testTheConsumerConnectionRefusesATls12OnlyBroker(): void
    {
        [$port, $ca] = $this->startServer('1.2');

        self::amqpConnect(static fn () => AmqpsConnection::open("amqps://guest:guest@127.0.0.1:{$port}/", $ca));

        self::assertSame('HANDSHAKE FAIL', $this->handshake());
    }

    public function testTheConsumerConnectionReachesATls13Broker(): void
    {
        [$port, $ca] = $this->startServer('1.3');

        self::amqpConnect(static fn () => AmqpsConnection::open("amqps://guest:guest@127.0.0.1:{$port}/", $ca));

        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * The process-wide TLS state PHP has (as in the §6.2 test).
     *
     * @return array<string, mixed>
     */
    private static function globalTlsState(): array
    {
        return [
            'default_stream_context' => stream_context_get_options(stream_context_get_default()),
            'openssl.cafile' => ini_get('openssl.cafile'),
            'openssl.capath' => ini_get('openssl.capath'),
            'curl.cainfo' => ini_get('curl.cainfo'),
            'OPENSSL_CONF' => getenv('OPENSSL_CONF'),
        ];
    }

    /** One REST call through the SDK's own Guzzle client; returns what it threw, if anything. */
    private static function restCall(AxiamClient $client): ?\Throwable
    {
        try {
            $client->oidcDiscover();
        } catch (\Throwable $e) {
            // The server answers `{}`, which is no discovery document: only a NetworkError
            // caused by a ConnectException says the connection itself failed.
            return $e;
        }

        return null;
    }

    private static function connectionFailed(?\Throwable $error): bool
    {
        if (!$error instanceof NetworkError) {
            return false;
        }
        for ($e = $error; $e !== null; $e = $e->getPrevious()) {
            if ($e instanceof ConnectException || str_contains($e->getMessage(), ConnectException::class)) {
                return true;
            }
        }

        return false;
    }

    /** Every message in `$error`'s cause chain, joined. */
    private static function messages(?\Throwable $error): string
    {
        $messages = [];
        for ($e = $error; $e !== null; $e = $e->getPrevious()) {
            $messages[] = $e->getMessage();
        }

        return implode("\n", $messages);
    }

    /** Opens an AMQP connection; the server's handshake line, not the outcome, is the verdict. */
    private static function amqpConnect(callable $connect): void
    {
        try {
            $connect();
        } catch (\Throwable) {
            // Expected either way: the test server speaks TLS, not AMQP.
        }
    }

    /**
     * A throwaway self-signed client identity (PEM certificate, PEM PKCS#8 key), made in memory.
     *
     * @return array{0: string, 1: string}
     */
    private static function clientIdentity(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        self::assertNotFalse($key);
        $csr = openssl_csr_new(['commonName' => 'axiam-sdk-test-only-tls13-client'], $key, ['digest_alg' => 'sha384']);
        self::assertNotFalse($csr);
        $x509 = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha384']);
        self::assertNotFalse($x509);
        self::assertTrue(openssl_x509_export($x509, $cert));
        self::assertTrue(openssl_pkey_export($key, $keyPem));

        return [$cert, $keyPem];
    }

    /**
     * Starts the test server capped at TLS `$version` ('1.2' | '1.3'), X25519 only.
     *
     * @return array{0: int, 1: string} the port, and the path of the certificate to trust
     */
    private function startServer(string $version): array
    {
        if (self::$serverBinary === '' || self::$dir === null) {
            self::markTestSkipped(self::$skipReason);
        }
        $ca = self::$dir . '/ca-' . bin2hex(random_bytes(4)) . '.pem';
        $process = proc_open(
            [self::$serverBinary, '-group', 'x25519', '-tls', $version, '-ca-out', $ca],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        fclose($pipes[0]);
        $this->servers[] = ['process' => $process, 'stdout' => $pipes[1]];

        stream_set_timeout($pipes[1], 10);
        $line = fgets($pipes[1]);
        if ($line === false || preg_match('/^LISTEN (\d+)$/', trim($line), $m) !== 1) {
            self::fail('the test server did not report its port');
        }

        return [(int) $m[1], $ca];
    }

    /** The first handshake line the most recently started server logged. */
    private function handshake(): string
    {
        $server = end($this->servers);
        self::assertNotFalse($server, 'no test server is running');
        $line = fgets($server['stdout']);
        self::assertIsString($line, 'the test server logged no handshake');

        return trim($line);
    }
}
