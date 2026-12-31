<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/** CONTRACT.md §27.4 rule 1: the three unauthenticated operations need no session. */
final class AnonymousOperationsTest extends TestCase
{
    private const BODY = '{"profile":"p","status":"ok","database":"ok"}';

    /** @var list<RequestInterface> */
    private array $sent = [];

    private function client(Response ...$responses): AxiamClient
    {
        $mock = new MockHandler($responses);

        return new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: '11111111-1111-4111-8111-111111111111',
            transportHandler: function (RequestInterface $r, array $options) use ($mock) {
                $this->sent[] = $r;

                return $mock($r, $options);
            },
            retryEnabled: false,
        );
    }

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, string}> */
    public static function calls(): iterable
    {
        yield 'health' => [static fn (AxiamClient $c) => $c->platform()->health(), '/health'];
        yield 'ready' => [static fn (AxiamClient $c) => $c->platform()->ready(), '/ready'];
        yield 'cancel_delete' => [
            static fn (AxiamClient $c) => $c->privacy()->cancelDelete(bin2hex(random_bytes(8))),
            '/api/v1/auth/account/delete/cancel',
        ];
    }

    /** @dataProvider calls */
    public function testItIsSentWithoutASession(\Closure $call, string $path): void
    {
        foreach ([200, 401] as $status) {
            $this->sent = [];
            try {
                $call($this->client(new Response($status, [], self::BODY), new Response(200, [], self::BODY)));
                self::assertSame(200, $status, 'a 401 was taken for an answer');
            } catch (AuthError) {
                self::assertSame(401, $status);
            }
            self::assertCount(1, $this->sent);
            self::assertSame($path, $this->sent[0]->getUri()->getPath());
            self::assertSame('', $this->sent[0]->getHeaderLine('Authorization'));
            self::assertSame('', $this->sent[0]->getHeaderLine('Cookie'));
        }
    }

    /** @dataProvider calls */
    public function testItIsSentAfterALogout(\Closure $call, string $path): void
    {
        $claims = rtrim(strtr(base64_encode('{"jti":"s1"}'), '+/', '-_'), '=');
        $jwt = 'e30.' . $claims . '.c2ln';
        $client = $this->client(
            new Response(200, ['Set-Cookie' => 'axiam_access=' . $jwt . '; Path=/'], '{"user":{"id":"u"}}'),
            new Response(204),
            new Response(200, [], self::BODY),
        );
        $client->login('admin@axiam.test', bin2hex(random_bytes(8)));
        $client->logout();
        $this->sent = [];

        $call($client);

        self::assertCount(1, $this->sent);
        self::assertSame($path, $this->sent[0]->getUri()->getPath());
        self::assertSame('', $this->sent[0]->getHeaderLine('Authorization'));
        self::assertSame('', $this->sent[0]->getHeaderLine('Cookie'));
    }

    public function testAnotherOperationIsStillRefused(): void
    {
        try {
            $this->client()->privacy()->listConsents();
            self::fail('no refusal');
        } catch (AuthError) {
            self::assertSame([], $this->sent);
        }
    }
}
