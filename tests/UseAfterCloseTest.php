<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** CONTRACT.md §18.1 rule 4: a call on a closed client is the SDK's own error, and sends nothing. */
final class UseAfterCloseTest extends TestCase
{
    private const ID = '00000000-0000-4000-8000-000000000001';

    /** @return iterable<string, array{callable(AxiamClient): mixed}> */
    public static function calls(): iterable
    {
        yield 'can' => [static fn (AxiamClient $c) => $c->can('read', self::ID)];
        yield 'oidcDiscover' => [static fn (AxiamClient $c) => $c->oidcDiscover()];
        yield 'oidcExchange' => [static fn (AxiamClient $c) => $c->oidcExchange('c', 'v', 'https://app.example/cb', 'n')];
        yield 'oidcRefresh' => [static fn (AxiamClient $c) => $c->oidcRefresh('r')];
        yield 'deviceAuthorize' => [static fn (AxiamClient $c) => $c->deviceAuthorize()];
        yield 'devicePoll' => [static fn (AxiamClient $c) => $c->devicePoll('d')];
        yield 'umaReadResource' => [static fn (AxiamClient $c) => $c->umaReadResource('p', self::ID)];
        yield 'umaDeleteResource' => [static fn (AxiamClient $c) => $c->umaDeleteResource('p', self::ID)];
        yield 'umaListResources' => [static fn (AxiamClient $c) => $c->umaListResources('p')];
        yield 'logoutUrl' => [static fn (AxiamClient $c) => $c->logoutUrl('t')];
        yield 'verifyLogoutToken' => [static fn (AxiamClient $c) => $c->verifyLogoutToken('t')];
        yield 'introspect' => [static fn (AxiamClient $c) => $c->introspect('t')];
        yield 'revoke' => [static fn (AxiamClient $c) => $c->revoke('t')];
        yield 'ssoStart' => [static fn (AxiamClient $c) => $c->ssoStart(self::ID, 'https://app.example/cb')];
        yield 'ssoStartOauth2' => [static fn (AxiamClient $c) => $c->ssoStartOauth2(self::ID, 'https://app.example/cb')];
        yield 'ssoProviders' => [static fn (AxiamClient $c) => $c->ssoProviders()];
        yield 'getUserInfo' => [static fn (AxiamClient $c) => $c->getUserInfo()];
        yield 'validateToken' => [static fn (AxiamClient $c) => $c->validateToken('t')];
        yield 'introspectToken' => [static fn (AxiamClient $c) => $c->introspectToken('t')];
    }

    /**
     * @dataProvider calls
     *
     * @param callable(AxiamClient): mixed $call
     */
    public function testAClosedClientSendsNothing(callable $call): void
    {
        $sent = 0;
        $client = new AxiamClient(
            baseUrl: 'https://axiam.example',
            tenant: 'acme',
            orgSlug: 'org',
            restOnly: true,
            transportHandler: static function () use (&$sent): PromiseInterface {
                ++$sent;

                return Create::promiseFor(new Response(200, [], '{}'));
            },
            oidcClientId: 'app',
            oidcClientSecret: 'not-a-secret',
            oidcTenantId: self::ID,
        );
        $client->close();

        try {
            $call($client);
            self::fail('a call on a closed client returned');
        } catch (NetworkError $e) {
            self::assertStringContainsString('client is closed', $e->getMessage());
        }
        self::assertSame(0, $sent);
    }
}
