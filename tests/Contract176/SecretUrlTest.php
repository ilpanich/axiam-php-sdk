<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/** CONTRACT.md §12.1 rule 3, "A secret in a URL", and §16.2 for `cancel_delete`. */
final class SecretUrlTest extends TestCase
{
    private function client(mixed ...$responses): AxiamClient
    {
        $client = new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: '11111111-1111-4111-8111-111111111111',
            transportHandler: $this->handler = new MockHandler([
                new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
                ...$responses,
            ]),
        );
        $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

        return $client;
    }

    private MockHandler $handler;

    public function testNoErrorHoldsATokenInAUrl(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        // What an HTTP library says: the request URL, quoted.
        $quoting = static fn (string $class): \Closure => static fn (RequestInterface $r) => Create::rejectionFor(
            new $class("failed for {$r->getUri()}", $r),
        );
        $failures = [
            'refused' => static fn (): mixed => $quoting(ConnectException::class),
            'dropped' => static fn (): mixed => $quoting(RequestException::class),
            'timeout' => static fn (): mixed => $quoting(ConnectException::class),
            'a broken Location' => static fn (string $token): mixed
                => new Response(302, ['Location' => "http://[x/?token={$token}"]),
        ];
        $calls = [
            'password_reset_context' => static fn (AxiamClient $c, string $t) => $c->passwordResetContext($t),
            'cancel_delete' => static fn (AxiamClient $c, string $t) => $c->privacy()->cancelDelete($t),
            'download_export' => static fn (AxiamClient $c, string $t) => $c->privacy()->downloadExport($t),
        ];

        try {
            foreach ($calls as $op => $call) {
                foreach ($failures as $how => $failure) {
                    $token = 't' . bin2hex(random_bytes(6));
                    $client = $this->client($failure($token));
                    try {
                        $call($client, $token);
                        self::fail("{$op}, {$how}: no error");
                    } catch (\Exception $e) {
                        for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
                            $seen = $cause->getMessage();
                            foreach ($cause->getTrace() as $frame) {
                                // The runner's and this test's own frames hold the token by design.
                                $class = $frame['class'] ?? '';
                                if ($class !== self::class && !str_starts_with($class, 'PHPUnit\\')) {
                                    $seen .= print_r($frame['args'] ?? [], true);
                                }
                            }
                            self::assertFalse(str_contains($seen, $token), "{$op}, {$how}: token in " . $cause::class);
                        }
                    }
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $previous);
        }
    }

    public function testCancelDeleteIsNeverRetried(): void
    {
        $client = $this->client(new Response(503), new Response(204));

        try {
            $client->privacy()->cancelDelete(bin2hex(random_bytes(8)));
            self::fail('the call was retried');
        } catch (NetworkError) {
            self::assertCount(1, $this->handler);
            self::assertTrue($this->handler->getLastOptions()['axiam_once'] ?? false);
        }
    }
}
