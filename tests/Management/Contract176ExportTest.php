<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Management;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Management\NotFoundError;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;

/** CONTRACT.md §27.8, "Raw bodies": the two exports return their content. */
final class Contract176ExportTest extends ManagementTestCase
{
    public function testTheExportsReturnTheirBytes(): void
    {
        $personal = "{\"name\":\"Zoë\"}\n";
        $client = $this->signedInClient();
        $this->handler->reset();
        $this->handler->append(new Response(200, ['Content-Type' => 'application/json'], $personal));
        self::assertSame($personal, $client->privacy()->downloadExport(bin2hex(random_bytes(8))));

        $trail = "{\"actor\":\"Zoë\"}\n{\"manifest\":true}\n";
        $this->handler->append(new Response(200, ['Content-Type' => 'application/x-ndjson'], $trail));
        self::assertSame($trail, $client->tenants()->inOrg(self::ORG_ID)->exportAudit(self::TENANT_ID));
    }

    public function testATruncatedExportIsAnErrorWithoutItsBytes(): void
    {
        $part = bin2hex(random_bytes(8));
        $client = $this->signedInClient();
        $this->handler->reset();
        $this->handler->append(new Response(200, ['Content-Length' => '4096'], $part));

        try {
            $client->privacy()->downloadExport(bin2hex(random_bytes(8)));
            self::fail('a short body was returned');
        } catch (NetworkError $e) {
            self::assertStringNotContainsString($part, $e->getMessage());
        }
    }

    public function testAMissingExportMapsAsUsual(): void
    {
        $client = $this->signedInClient();
        $this->handler->reset();
        $this->handler->append(new Response(404, [], '{"error":"not_found"}'));

        $this->expectException(NotFoundError::class);
        $client->privacy()->downloadExport(bin2hex(random_bytes(8)));
    }

    public function testDownloadExportIsNeverRetried(): void
    {
        foreach ([new Response(503), new ConnectException('gone', new Request('GET', '/'))] as $failure) {
            $handler = new MockHandler([
                new Response(200, ['Set-Cookie' => 'axiam_access=t0ken; Path=/'], (string) json_encode([
                    'user' => ['id' => self::ORG_ID],
                ])),
                $failure,
                new Response(200, [], 'late'),
            ]);
            // §16 is on here, unlike in the shared rig.
            $client = new AxiamClient(
                self::BASE_URL,
                self::TENANT,
                orgId: self::ORG_ID,
                oidcTenantId: self::TENANT_ID,
                transportHandler: $handler,
            );
            $client->login('admin@axiam.test', bin2hex(random_bytes(8)));

            try {
                $client->privacy()->downloadExport(bin2hex(random_bytes(8)));
                self::fail('the call was retried');
            } catch (NetworkError) {
                self::assertCount(1, $handler);
            }
        }
    }
}
