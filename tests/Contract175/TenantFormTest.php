<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Account\PasswordResetRequest;
use Axiam\Sdk\AxiamClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** CONTRACT.md §5.1: a tenant configured by UUID is sent as `tenant_id`, not as a slug. */
final class TenantFormTest extends TestCase
{
    private const TENANT = '6f8f5771-5090-4a26-b245-3988d9a1501b';

    /** @return iterable<string,array{\Closure}> */
    public static function calls(): iterable
    {
        yield 'password sign-in' => [static fn (AxiamClient $c) => $c->login('a@example.com', bin2hex(random_bytes(8)))];
        yield 'passkey sign-in' => [static fn (AxiamClient $c) => $c->webauthnDiscoverableStart()];
        yield 'password reset' => [static fn (AxiamClient $c) => $c->requestPasswordReset(new PasswordResetRequest('a@example.com'))];
    }

    /** @dataProvider calls */
    public function testATenantUuidTravelsAsTenantId(\Closure $call): void
    {
        $body = $this->sentBy(self::TENANT, $call);

        self::assertSame(self::TENANT, $body['tenant_id'] ?? null);
        self::assertArrayNotHasKey('tenant_slug', $body);
    }

    /** @dataProvider calls */
    public function testASlugStillTravelsAsTenantSlug(\Closure $call): void
    {
        $body = $this->sentBy('acme', $call);

        self::assertSame('acme', $body['tenant_slug'] ?? null);
        self::assertArrayNotHasKey('tenant_id', $body);
    }

    public function testAnEnrolmentConvertsForTheManagementRequests(): void
    {
        $model = (new \Axiam\Sdk\Opaque\OpaqueEnrollment('session', '0a1b'))->toManagementModel();

        self::assertSame(['opaque_session' => 'session', 'registration_record' => '0a1b'], $model->toArray());
    }

    /** @return array<string,mixed> */
    private function sentBy(string $tenant, \Closure $call): array
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([new Response(400)]));
        $stack->push(Middleware::history($history));
        $client = new AxiamClient(
            'https://axiam.test',
            $tenant,
            orgId: '44444444-4444-4444-4444-444444444444',
            transportHandler: $stack,
        );
        try {
            $call($client);
        } catch (\Throwable) {
            // Only the request body is under test.
        }
        self::assertNotEmpty($history);

        return (array) json_decode((string) $history[0]['request']->getBody(), true);
    }
}
