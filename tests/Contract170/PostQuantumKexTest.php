<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract170;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Grpc\AuthzGrpcClient;
use Axiam\Sdk\Reactor\AmqpLibReactorTransport;
use Axiam\Sdk\Tls\PostQuantumKex;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/**
 * CONTRACT.md §6.2 (contract 1.70) — post-quantum key exchange.
 *
 * The capability query (rule 4) is checked against the stack in this process, and the three
 * required tests run on a real TLS 1.3 handshake, per transport:
 *
 * 1. a server that accepts ONLY `X25519MLKEM768`: the handshake succeeds where
 *    {@see AxiamClient::postQuantumKexAvailable()} reports `true` for the transport and fails
 *    where it reports `false` — so the assertion holds in every runtime, whatever OpenSSL CI
 *    links, and it is what keeps the query honest;
 * 2. a server that accepts only X25519: the handshake succeeds everywhere;
 * 3. no global state: the process-wide TLS settings PHP has (the default stream context,
 *    the `openssl.*` ini settings, `OPENSSL_CONF`) are the same after the SDK built its client
 *    and completed handshake 1 as before.
 *
 * The server is `pq_tls_server/main.go`, built at test time with Go ≥ 1.24 (whose
 * `crypto/tls` has the hybrid group). It generates its own throwaway certificate in memory
 * and writes only the certificate, which the client trusts through `customCa`; no key is ever
 * written or committed. Neither cURL nor PHP's stream layer reports the negotiated group, so
 * the server's own log line for each handshake is the oracle. Where no Go ≥ 1.24 toolchain is
 * available only the handshake tests are skipped, with that reason.
 *
 * gRPC: `ext-grpc` is not installed in CI; its handshake tests run only where it is loaded.
 */
final class PostQuantumKexTest extends TestCase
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
            self::$skipReason = 'no Go toolchain on the PATH to build the X25519MLKEM768 test server (Go >= 1.24 needed)';

            return;
        }
        $version = (string) shell_exec(escapeshellarg($go) . ' env GOVERSION 2>/dev/null');
        if (preg_match('/go(\d+\.\d+)/', $version, $m) !== 1 || version_compare($m[1], '1.24', '<')) {
            self::$skipReason = 'Go ' . trim($version) . ' has no X25519MLKEM768; Go >= 1.24 is needed for the test server';

            return;
        }

        $dir = sys_get_temp_dir() . '/axiam-pq-' . bin2hex(random_bytes(8));
        if (!mkdir($dir, 0700)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        self::$dir = $dir;

        $process = proc_open(
            [$go, 'build', '-o', "{$dir}/pq_tls_server", __DIR__ . '/pq_tls_server/main.go'],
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
            // The server is test-only code: a toolchain that cannot build it is a skip reason,
            // never a verdict on the SDK.
            self::$skipReason = 'go build of the test server failed: ' . trim($err);

            return;
        }
        self::$serverBinary = "{$dir}/pq_tls_server";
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
    // Rule 4 — the capability query
    // ------------------------------------------------------------------

    public function testTheQueryReportsEveryShippedTransportFromTheStackInUse(): void
    {
        $answer = (new AxiamClient('https://api.test', 'acme'))->postQuantumKexAvailable();

        self::assertSame(['rest', 'grpc', 'amqp'], array_keys($answer->toArray()));
        self::assertSame(PostQuantumKex::curlOffersHybrid(), $answer->rest);
        self::assertFalse($answer->grpc, 'ext-grpc exposes no group setting: an answer the SDK cannot establish is false');
        self::assertSame(PostQuantumKex::streamsOfferHybrid(), $answer->amqp);
    }

    public function testTheGroupListIsSetOnTheSdksOwnClientExactlyWhenRestReportsTrue(): void
    {
        $client = new AxiamClient('https://api.test', 'acme');
        $expected = $client->postQuantumKexAvailable()->rest
            ? [(int) \constant('CURLOPT_SSL_EC_CURVES') => PostQuantumKex::CURL_GROUPS]
            : [];

        self::assertSame($expected, $client->debugCurlOptions());
        self::assertStringStartsWith('*X25519MLKEM768:', PostQuantumKex::CURL_GROUPS, 'the hybrid group is the first preference');
        self::assertStringContainsString('X25519:', PostQuantumKex::CURL_GROUPS, 'X25519 stays offered as the fallback');
        self::assertStringContainsString('P-256', PostQuantumKex::CURL_GROUPS, 'P-256 stays offered');
    }

    public function testAHandlerThatIsNotCurlIsReportedHonestly(): void
    {
        $client = new AxiamClient('https://api.test', 'acme', transportHandler: new MockHandler([new Response(200)]));

        self::assertFalse($client->postQuantumKexAvailable()->rest);
        self::assertSame([], $client->debugCurlOptions());
    }

    /** @return iterable<string, array{0: string, 1: string, 2: bool}> */
    public static function curlBackends(): iterable
    {
        yield 'OpenSSL 3.5.0' => ['OpenSSL/3.5.0', '8.14.1', true];
        yield 'OpenSSL 3.6.1' => ['OpenSSL/3.6.1', '8.17.0', true];
        yield 'OpenSSL 3.0.13' => ['OpenSSL/3.0.13', '8.5.0', false];
        yield 'OpenSSL 3.4.1' => ['OpenSSL/3.4.1', '8.12.0', false];
        yield 'libcurl too old for CURLOPT_SSL_EC_CURVES' => ['OpenSSL/3.5.0', '7.72.0', false];
        yield 'LibreSSL' => ['LibreSSL/3.9.2', '8.7.1', false];
        yield 'BoringSSL' => ['BoringSSL', '8.7.1', false];
        yield 'GnuTLS' => ['GnuTLS/3.8.3', '8.5.0', false];
        yield 'multi-SSL, OpenSSL selected' => ['OpenSSL/3.5.0 (Schannel)', '8.14.1', true];
        yield 'multi-SSL, OpenSSL not selected' => ['Schannel (OpenSSL/3.5.0)', '8.14.1', false];
    }

    /** @dataProvider curlBackends */
    public function testTheRestAnswerFollowsLibcurlsTlsBackend(string $ssl, string $curl, bool $expected): void
    {
        if (!\defined('CURLOPT_SSL_EC_CURVES')) {
            self::markTestSkipped('this PHP build has no CURLOPT_SSL_EC_CURVES');
        }
        self::assertSame($expected, PostQuantumKex::curlOffersHybrid($ssl, $curl));
    }

    public function testTheAmqpAnswerFollowsTheOpenSslBehindExtOpenssl(): void
    {
        self::assertTrue(PostQuantumKex::streamsOfferHybrid('3.5.0'));
        self::assertTrue(PostQuantumKex::streamsOfferHybrid('3.6.0'));
        self::assertFalse(PostQuantumKex::streamsOfferHybrid('3.4.1'));
        self::assertFalse(PostQuantumKex::streamsOfferHybrid('3.0.13'));
    }

    // ------------------------------------------------------------------
    // Required tests 1-3, REST
    // ------------------------------------------------------------------

    public function testRestAgainstAHybridOnlyServerFollowsTheQueryAndChangesNoGlobalState(): void
    {
        $before = self::globalTlsState();
        [$port, $ca] = $this->startServer('hybrid');

        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);
        $offers = $client->postQuantumKexAvailable()->rest;
        $error = self::restCall($client);

        if ($offers) {
            self::assertFalse(self::connectionFailed($error), 'REST reports X25519MLKEM768 but the handshake failed');
            self::assertSame('HANDSHAKE OK X25519MLKEM768', $this->handshake());
        } else {
            self::assertTrue(self::connectionFailed($error), 'REST reports no X25519MLKEM768 but a hybrid-only server accepted it');
            self::assertSame('HANDSHAKE FAIL', $this->handshake());
        }

        // Required test 3.
        self::assertSame($before, self::globalTlsState());
    }

    public function testRestAgainstAnX25519OnlyServerSucceedsEverywhere(): void
    {
        [$port, $ca] = $this->startServer('x25519');

        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);

        self::assertFalse(self::connectionFailed(self::restCall($client)));
        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    // ------------------------------------------------------------------
    // Contract 1.75, §6.2 rule 7: the further groups
    // ------------------------------------------------------------------

    /** @return iterable<string, array{string, string}> server group, its name */
    public static function furtherGroups(): iterable
    {
        yield 'SecP256r1MLKEM768' => ['p256mlkem768', 'SecP256r1MLKEM768'];
        yield 'SecP384r1MLKEM1024' => ['p384mlkem1024', 'SecP384r1MLKEM1024'];
        yield 'P-521, a classical group the list keeps' => ['p521', 'secp521r1'];
    }

    /** @dataProvider furtherGroups */
    public function testRestReachesAServerThatAcceptsOnlyAFurtherGroup(string $group, string $name): void
    {
        [$port, $ca] = $this->startServer($group);
        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);
        if ($group !== 'p521' && (!$client->postQuantumKexAvailable()->rest || !self::goHasNistHybrids())) {
            self::markTestSkipped('needs libcurl on OpenSSL >= 3.5 and Go >= 1.26');
        }

        self::assertFalse(self::connectionFailed(self::restCall($client)));
        self::assertSame("HANDSHAKE OK {$name}", $this->handshake());
    }

    public function testTheDefaultClientHelloListsTheGroupsInOrderAndNoPureMlKem(): void
    {
        [$port, $ca] = $this->startServer('x25519', hello: true);
        $client = new AxiamClient("https://127.0.0.1:{$port}", 'acme', customCa: $ca, retryEnabled: false);
        if (!$client->postQuantumKexAvailable()->rest) {
            self::markTestSkipped('needs libcurl on OpenSSL >= 3.5');
        }
        self::restCall($client);

        $ids = array_map('intval', array_slice(explode(' ', $this->handshake()), 1));
        // X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, secp384r1.
        self::assertSame([4588, 4587, 4589, 29, 23, 24], array_slice($ids, 0, 6));
        self::assertSame([], array_intersect($ids, [512, 513, 514]), 'no pure ML-KEM group');
    }

    private static function goHasNistHybrids(): bool
    {
        preg_match('/go(\d+\.\d+)/', (string) shell_exec('go env GOVERSION 2>/dev/null'), $m);

        return version_compare($m[1] ?? '0', '1.26', '>=');
    }

    // ------------------------------------------------------------------
    // Required tests 1-3, AMQP (the §22 reactor's amqps:// connection)
    // ------------------------------------------------------------------

    public function testAmqpAgainstAHybridOnlyServerFollowsTheQueryAndChangesNoGlobalState(): void
    {
        $before = self::globalTlsState();
        [$port, $ca] = $this->startServer('hybrid');
        $offers = (new AxiamClient('https://api.test', 'acme'))->postQuantumKexAvailable()->amqp;

        self::amqpConnect($port, $ca);

        self::assertSame($offers ? 'HANDSHAKE OK X25519MLKEM768' : 'HANDSHAKE FAIL', $this->handshake());
        self::assertSame($before, self::globalTlsState());
    }

    public function testAmqpAgainstAnX25519OnlyServerSucceedsEverywhere(): void
    {
        [$port, $ca] = $this->startServer('x25519');

        self::amqpConnect($port, $ca);

        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    // ------------------------------------------------------------------
    // Required tests 1-2, gRPC (only where ext-grpc is loaded)
    // ------------------------------------------------------------------

    public function testGrpcAgainstAHybridOnlyServerFollowsTheQuery(): void
    {
        self::requireGrpc();
        [$port, $ca] = $this->startServer('hybrid');
        $offers = (new AxiamClient('https://api.test', 'acme'))->postQuantumKexAvailable()->grpc;

        self::grpcConnect($port, $ca);

        self::assertSame($offers ? 'HANDSHAKE OK X25519MLKEM768' : 'HANDSHAKE FAIL', $this->handshake());
    }

    public function testGrpcAgainstAnX25519OnlyServerSucceedsEverywhere(): void
    {
        self::requireGrpc();
        [$port, $ca] = $this->startServer('x25519');

        self::grpcConnect($port, $ca);

        self::assertSame('HANDSHAKE OK x25519', $this->handshake());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * The process-wide TLS state PHP has: the default stream context's options, the
     * `openssl.*` ini settings and the `OPENSSL_CONF` / `SSL_CERT_*` environment.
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
            'SSL_CERT_FILE' => getenv('SSL_CERT_FILE'),
            'SSL_CERT_DIR' => getenv('SSL_CERT_DIR'),
        ];
    }

    /** One REST call through the SDK's own Guzzle client; returns what it threw, if anything. */
    private static function restCall(AxiamClient $client): ?\Throwable
    {
        try {
            $client->oidcDiscover();
        } catch (\Throwable $e) {
            // The server answers `{}`, which is no discovery document: only a NetworkError
            // says the connection itself failed.
            return $e;
        }

        return null;
    }

    /**
     * Whether `$error` is the connection itself failing (a {@see NetworkError} caused by a
     * Guzzle {@see ConnectException}, which the SDK carries as the object or, wrapped, by name)
     * rather than the SDK refusing the `{}` the test server answers once a handshake has
     * succeeded.
     */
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

    /** Opens the reactor's amqps:// connection; the test server closes it after the handshake. */
    private static function amqpConnect(int $port, string $ca): void
    {
        try {
            AmqpLibReactorTransport::connect("amqps://guest:guest@127.0.0.1:{$port}/", $ca);
        } catch (\Throwable) {
            // Expected either way: the test server speaks TLS, not AMQP. The handshake line
            // it logged is the verdict.
        }
    }

    private static function requireGrpc(): void
    {
        if (!\extension_loaded('grpc')) {
            self::markTestSkipped('ext-grpc is not loaded; the gRPC transport cannot be exercised here');
        }
    }

    /** Opens the SDK's own gRPC channel and waits for it to attempt the handshake. */
    private static function grpcConnect(int $port, string $ca): void
    {
        $caPem = file_get_contents($ca);
        self::assertIsString($caPem);
        $client = new AuthzGrpcClient("127.0.0.1:{$port}", static fn (): ?string => null, 'acme', customCaPem: $caPem);
        try {
            $client->waitForReady(5_000_000);
        } finally {
            $client->close();
        }
    }

    /**
     * Starts the test server accepting only `$group` (see the server's `-group`).
     *
     * @return array{0: int, 1: string} the port, and the path of the certificate to trust
     */
    private function startServer(string $group, bool $hello = false): array
    {
        if (self::$serverBinary === '' || self::$dir === null) {
            self::markTestSkipped(self::$skipReason);
        }
        $ca = self::$dir . "/ca-{$group}-" . bin2hex(random_bytes(4)) . '.pem';
        $process = proc_open(
            [self::$serverBinary, '-group', $group, '-ca-out', $ca, '-hello=' . ($hello ? 'true' : 'false')],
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
