<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** CONTRACT.md §12.1 rule 3, "Reads": no read is redirected off its origin. */
final class RedirectTest extends TestCase
{
    /** @var list<resource> */
    private array $servers = [];

    protected function tearDown(): void
    {
        foreach ($this->servers as $server) {
            proc_terminate($server);
            proc_close($server);
        }
    }

    /** @return array{0: int, 1: string} The port and the request log. */
    private function server(string $to): array
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);
        $log = (string) tempnam(sys_get_temp_dir(), 'axiam');
        $server = proc_open(
            [PHP_BINARY, '-S', "127.0.0.1:{$port}", __DIR__ . '/redirect-server.php'],
            [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
            null,
            ['AXIAM_TEST_LOG' => $log, 'AXIAM_TEST_TO' => $to] + getenv(),
        );
        $this->servers[] = $server;
        for ($i = 0; $i < 200; $i++) {
            $socket = @fsockopen('127.0.0.1', $port);
            if ($socket !== false) {
                fclose($socket);

                return [$port, $log];
            }
            usleep(10_000);
        }
        self::fail('the test server did not start');
    }

    public function testNoReadReachesAnotherPortOrHost(): void
    {
        [$target, $reached] = $this->server('');

        foreach (['127.0.0.1', 'localhost'] as $host) {
            [$port] = $this->server("http://{$host}:{$target}");
            $client = new AxiamClient("http://127.0.0.1:{$port}", 'acme', orgId: '11111111-1111-4111-8111-111111111111');
            $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

            $reads = [
                'management' => static fn () => $client->users()->listItems(),
                'export' => static fn () => $client->privacy()->downloadExport('abc'),
                'discovery' => static fn () => $client->oidcDiscover(),
            ];
            foreach ($reads as $name => $read) {
                try {
                    $read();
                    self::fail("{$host}, {$name}: the redirect was followed or ignored");
                } catch (NetworkError $e) {
                    self::assertStringNotContainsString((string) $target, $e->getMessage());
                }
            }
        }

        self::assertSame('', (string) file_get_contents($reached), 'requests reached the target');
    }

    public function testADiscoveryRequestCarriesNoBearerAndAnotherPortNothing(): void
    {
        $handler = new MockHandler([
            new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
            new Response(200, [], '{}'),
        ]);
        $client = new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: '11111111-1111-4111-8111-111111111111',
            transportHandler: $handler,
        );
        $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

        try {
            $client->oidcDiscover();
        } catch (\Exception) {
            // The empty document is refused; the request is what counts.
        }

        self::assertSame('/.well-known/openid-configuration', $handler->getLastRequest()?->getUri()->getPath());
        self::assertSame('', $handler->getLastRequest()->getHeaderLine('Authorization'));
    }
}
