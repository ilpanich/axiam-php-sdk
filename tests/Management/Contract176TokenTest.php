<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Management;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Rest\SingleDeliveryMiddleware;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/** CONTRACT.md §27.8: the export link's token, and the client's curl defaults. */
final class Contract176TokenTest extends TestCase
{
    public function testNoExportErrorHoldsTheToken(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        // What an HTTP library says: the request URL, quoted.
        $quoting = static fn (string $why): \Closure => static fn (RequestInterface $r) => Create::rejectionFor(
            $why === 'broken transfer'
                ? new RequestException("{$why} for {$r->getUri()}", $r)
                : new ConnectException("{$why} for {$r->getUri()}", $r),
        );
        $failures = [
            'refused connection' => $quoting('connection refused'),
            'broken transfer' => $quoting('broken transfer'),
            'timeout' => $quoting('timed out'),
            'status 503' => new Response(503),
            'status 401' => new Response(401),
        ];

        try {
            foreach ($failures as $name => $failure) {
                $token = 't' . bin2hex(random_bytes(6));
                $client = new AxiamClient(
                    'https://axiam.test',
                    'acme',
                    orgId: '11111111-1111-4111-8111-111111111111',
                    transportHandler: new MockHandler([
                        new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
                        $failure,
                        new Response(401),
                    ]),
                );
                $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

                try {
                    $client->privacy()->downloadExport($token);
                    self::fail("{$name}: no error");
                } catch (\Exception $e) {
                    for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
                        $seen = $cause->getMessage();
                        foreach ($cause->getTrace() as $frame) {
                            if (!str_starts_with($frame['class'] ?? '', 'PHPUnit\\')) {
                                $seen .= print_r($frame['args'] ?? [], true);
                            }
                        }
                        self::assertFalse(str_contains($seen, $token), "{$name}: token in " . $cause::class);
                    }
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $previous);
        }
    }

    /** A redirect or link header can quote a URL with a secret in it, so none is echoed. */
    public function testNoErrorEchoesAHeaderThatCarriesAUrl(): void
    {
        foreach (['Location', 'Content-Location', 'Refresh', 'Link'] as $header) {
            $token = 't' . bin2hex(random_bytes(6));
            $response = new Response(302, [$header => "https://axiam.test/api/v1/account/export/{$token}"]);
            $client = new AxiamClient(
                'https://axiam.test',
                'acme',
                orgId: '11111111-1111-4111-8111-111111111111',
                transportHandler: new MockHandler([
                    new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
                    $response,
                ]),
            );
            $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

            try {
                $client->privacy()->downloadExport($token);
                self::fail("{$header}: no error");
            } catch (NetworkError $e) {
                self::assertFalse(str_contains($e->getMessage(), $token), "{$header}: echoed");
            }
            self::assertFalse(
                str_contains(NetworkError::fromResponse($response)->getMessage(), $token),
                "{$header}: echoed by fromResponse",
            );
        }
    }

    public function testASentOnceReadKeepsTheClientsCurlOptions(): void
    {
        $seen = [];
        $handler = static function (RequestInterface $r, array $options) use (&$seen) {
            $seen = $options;

            return Create::promiseFor(new Response(200));
        };
        $stack = new SingleDeliveryMiddleware(true);
        $stack($handler)(
            new Request('GET', 'https://axiam.test/x'),
            ['axiam_once' => true, 'curl' => [\CURLOPT_SSLVERSION => 7]],
        )->wait();

        self::assertSame(7, $seen['curl'][\CURLOPT_SSLVERSION]);
        self::assertTrue($seen['curl'][\CURLOPT_FRESH_CONNECT]);

        $client = new MockHandler([
            new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
            new Response(200, [], 'x'),
        ]);
        $sdk = new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: '11111111-1111-4111-8111-111111111111',
            transportHandler: $client,
        );
        $sdk->login('admin@axiam.test', bin2hex(random_bytes(8)));
        $sdk->privacy()->downloadExport('abc');

        // A per-request `curl` array would replace the client's (TLS groups among them).
        self::assertArrayNotHasKey('curl', $client->getLastOptions());
        self::assertTrue($client->getLastOptions()['axiam_once'] ?? false);
    }
}
