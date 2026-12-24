<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\Sensitive;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * The server gives `axiam_access` a `Max-Age` equal to the token's lifetime, so after it the
 * cookie is no longer sent while `axiam_refresh` lives on. Refresh must still work then. The
 * clock is injected by moving the stored cookie's expiry into the past: no sleeps.
 */
final class RefreshAfterCookieExpiryTest extends TestCase
{
    private const BASE = 'https://api.test';

    /** @var list<RequestInterface> */
    private array $checks = [];
    /** @var list<string> */
    private array $refreshBodies = [];

    private static function session(): Response
    {
        $part = static fn (array $v): string => rtrim(strtr(base64_encode((string) json_encode($v)), '+/', '-_'), '=');
        $token = $part(['alg' => 'EdDSA']) . '.' . $part(['sub' => 'u', 'tenant_id' => 't', 'org_id' => 'o', 'jti' => 'j']) . '.sig';

        return new Response(200, [
            'Set-Cookie' => [
                'axiam_access=' . $token . '; Path=/; Max-Age=900',
                'axiam_refresh=r; Path=/api/v1/auth/refresh; Max-Age=2592000',
            ],
            'X-CSRF-Token' => 'c',
        ], (string) json_encode(['user' => ['id' => 'u'], 'session_id' => 's', 'expires_in' => 900]));
    }

    private function expiredClient(string $signIn = 'login'): AxiamClient
    {
        $handler = function (RequestInterface $request, array $options): PromiseInterface {
            $path = $request->getUri()->getPath();
            $cookie = $request->getHeaderLine('Cookie');
            if ($path === '/api/v1/auth/refresh') {
                $this->refreshBodies[] = (string) $request->getBody();

                return Create::promiseFor(str_contains($cookie, 'axiam_refresh=') ? self::session() : new Response(401));
            }
            if ($path === '/api/v1/authz/check') {
                $this->checks[] = $request;

                return Create::promiseFor(
                    str_contains($cookie, 'axiam_access=') ? new Response(200, [], '{"allowed":true}') : new Response(401),
                );
            }

            return Create::promiseFor($path === '/api/v1/auth/logout' ? new Response(204) : self::session());
        };
        $client = new AxiamClient(self::BASE, 'acme', transportHandler: $handler, restOnly: true);
        if ($signIn === 'login') {
            $client->login('a@example.test', 'pw');
        } else {
            $client->verifyMfa(new Sensitive('mfa'), '123456');
        }

        $session = (new \ReflectionProperty($client, 'session'))->getValue($client);
        foreach ($session->cookieJar() as $cookie) {
            if ($cookie->getName() === 'axiam_access') {
                $cookie->setExpires(time() - 1);
            }
        }

        return $client;
    }

    /** @return iterable<string, array{string}> */
    public static function signIns(): iterable
    {
        yield 'login' => ['login'];
        yield 'verifyMfa' => ['verifyMfa'];
    }

    /** @dataProvider signIns */
    public function testAutomaticRefreshAfterTheAccessCookieExpired(string $signIn): void
    {
        $client = $this->expiredClient($signIn);

        self::assertTrue($client->checkAccess('read', 'r'));
        self::assertStringNotContainsString('axiam_access=', $this->checks[0]->getHeaderLine('Cookie'));
        self::assertSame(['{"tenant_id":"t","org_id":"o"}'], $this->refreshBodies);
    }

    public function testExplicitRefreshAfterTheAccessCookieExpired(): void
    {
        $client = $this->expiredClient();

        $client->refresh();

        self::assertSame(['{"tenant_id":"t","org_id":"o"}'], $this->refreshBodies);
    }

    public function testNoRefreshAfterLogout(): void
    {
        $client = $this->expiredClient();
        // The access cookie is gone, so the logout itself refreshes once (§9 rule 9).
        $client->logout();
        self::assertCount(1, $this->refreshBodies);

        try {
            $client->refresh();
            self::fail('refresh succeeded after logout');
        } catch (AuthError) {
        }
        self::assertCount(1, $this->refreshBodies);
    }

    public function testNoRefreshAfterClose(): void
    {
        $client = $this->expiredClient();
        $client->close();

        try {
            $client->refresh();
            self::fail('refresh succeeded after close');
        } catch (AuthError | NetworkError) {
        }
        self::assertSame([], $this->refreshBodies);
    }
}
