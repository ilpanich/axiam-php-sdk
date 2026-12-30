<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\AxiamClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** A read redirected from `http:80` to `https:443` of the base host keeps its session. */
final class UpgradeOriginTest extends TestCase
{
    public function testTheUpgradedReadKeepsItsSessionHeaders(): void
    {
        $handler = new MockHandler([
            new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], '{"user":{"id":"u"}}'),
            new Response(301, ['Location' => 'https://axiam.test/api/v1/users']),
            new Response(200, [], '{"items":[],"total":0}'),
        ]);
        $client = new AxiamClient(
            'http://axiam.test',
            'acme',
            orgId: '11111111-1111-4111-8111-111111111111',
            transportHandler: $handler,
        );
        $client->login('admin@axiam.test', bin2hex(random_bytes(8)));
        $client->users()->listItems();

        $sent = $handler->getLastRequest();
        self::assertSame('https', $sent?->getUri()->getScheme());
        self::assertSame('Bearer t0ken', $sent->getHeaderLine('Authorization'));
        self::assertSame('acme', $sent->getHeaderLine('X-Tenant-ID'));
        self::assertStringContainsString('axiam_access=', $sent->getHeaderLine('Cookie'));
    }
}
