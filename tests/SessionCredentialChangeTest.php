<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Session;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * CONTRACT.md §9 rules 8 and 9. A synchronous PHP program cannot run a login while its own
 * refresh or request is on the wire; a program that uses the promises (or a runtime that
 * yields inside Guzzle) can. The held response is a promise resolved by hand: no sleeps.
 */
final class SessionCredentialChangeTest extends TestCase
{
    private const BASE = 'https://api.test';

    /** @var list<RequestInterface> */
    private array $sent = [];
    /** @var list<string> */
    private array $logins = ['first', 'second'];
    private ?Promise $held = null;
    private string $holdPath = '';
    private int|string $logoutAnswer = 204;

    private static function token(string $who): string
    {
        $part = static fn (array $v): string => rtrim(strtr(base64_encode((string) json_encode($v)), '+/', '-_'), '=');

        return $part(['alg' => 'EdDSA']) . '.' . $part(['sub' => $who, 'tenant_id' => 't', 'org_id' => 'o', 'jti' => $who, 'exp' => 9999999999]) . '.sig';
    }

    private static function session(string $who): Response
    {
        return new Response(200, [
            'Set-Cookie' => ['axiam_access=' . self::token($who) . '; Path=/', 'axiam_refresh=r-' . $who . '; Path=/api/v1/auth/refresh'],
            'X-CSRF-Token' => 'csrf-' . $who,
        ], (string) json_encode(['user' => ['id' => $who, 'organization_level' => true], 'session_id' => $who, 'expires_in' => 900]));
    }

    private function client(): AxiamClient
    {
        $handler = function (RequestInterface $request, array $options): PromiseInterface {
            $this->sent[] = $request;
            $path = $request->getUri()->getPath();
            if ($path === $this->holdPath && $this->held === null) {
                return $this->held = new Promise();
            }

            return match ($path) {
                '/api/v1/auth/login' => Create::promiseFor(self::session((string) array_shift($this->logins))),
                '/api/v1/auth/logout' => $this->logoutAnswer === 'timeout'
                    ? Create::rejectionFor(new ConnectException('timed out', $request))
                    : Create::promiseFor(new Response((int) $this->logoutAnswer)),
                default => Create::promiseFor(new Response(200, [], '{"allowed":true}')),
            };
        };

        return new AxiamClient(self::BASE, 'acme', transportHandler: $handler, restOnly: true);
    }

    private static function property(AxiamClient $client, string $name): mixed
    {
        return (new \ReflectionProperty($client, $name))->getValue($client);
    }

    private static function sessionOf(AxiamClient $client): Session
    {
        $session = self::property($client, 'session');
        \assert($session instanceof Session);

        return $session;
    }

    /** @return array<string,string> */
    private static function jar(AxiamClient $client): array
    {
        $out = [];
        foreach (self::sessionOf($client)->cookieJar() as $cookie) {
            $out[$cookie->getName()] = (string) $cookie->getValue();
        }

        return $out;
    }

    private function sentTo(string $path): int
    {
        return \count(array_filter($this->sent, static fn (RequestInterface $r): bool => $r->getUri()->getPath() === $path));
    }

    /** @return iterable<string, array{string, int}> */
    public static function lateRefreshes(): iterable
    {
        foreach (['login', 'logout', 'close'] as $change) {
            foreach ([200, 401] as $status) {
                yield "$change $status" => [$change, $status];
            }
        }
    }

    /** @dataProvider lateRefreshes */
    public function testALateRefreshRestoresNothing(string $change, int $status): void
    {
        $this->holdPath = '/api/v1/auth/refresh';
        $client = $this->client();
        $client->login('a@example.test', 'pw');
        $refresh = self::sessionOf($client)->refreshIfNeeded();

        match ($change) {
            'login' => $client->login('b@example.test', 'pw'),
            'logout' => $client->logout(),
            'close' => $client->close(),
        };
        $this->held?->resolve($status === 200 ? self::session('stale') : new Response(401));

        try {
            $refresh->wait();
            self::fail('the late refresh succeeded');
        } catch (AuthError) {
        }

        if ($change === 'login') {
            self::assertSame(['axiam_access' => self::token('second'), 'axiam_refresh' => 'r-second'], self::jar($client));
            self::assertSame('csrf-second', self::sessionOf($client)->csrfToken());
        } else {
            self::assertSame([], self::jar($client));
            self::assertNull(self::sessionOf($client)->csrfToken());
        }
    }

    public function testALate401IsNotReplayedUnderTheNewSession(): void
    {
        $this->holdPath = '/api/v1/things';
        $client = $this->client();
        $client->login('a@example.test', 'pw');
        $http = self::property($client, 'authzHttp');
        \assert($http instanceof Client);
        $request = $http->postAsync('/api/v1/things');

        $client->login('b@example.test', 'pw');
        $this->held?->resolve(new Response(401));

        try {
            $request->wait();
            self::fail('the request of the earlier session was answered');
        } catch (AuthError) {
        }
        self::assertSame(1, $this->sentTo('/api/v1/things'));
        self::assertSame(0, $this->sentTo('/api/v1/auth/refresh'));
    }

    public function testALate401IsNotReplayedUnderAnotherTenant(): void
    {
        $this->holdPath = '/api/v1/things';
        $client = $this->client();
        $client->login('a@example.test', 'pw');
        $http = self::property($client, 'authzHttp');
        \assert($http instanceof Client);
        $request = $http->postAsync('/api/v1/things');

        $client->actingTenant('44444444-4444-4444-4444-444444444444');
        $this->held?->resolve(new Response(401));

        try {
            $request->wait();
            self::fail('the request was repeated under another tenant');
        } catch (AuthError) {
        }
        self::assertSame(1, $this->sentTo('/api/v1/things'));
    }

    public function testARetryIsNotSentUnderAnotherSession(): void
    {
        $client = null;
        $handler = function (RequestInterface $request) use (&$client): PromiseInterface {
            $this->sent[] = $request;
            if ($request->getUri()->getPath() === '/api/v1/auth/login') {
                return Create::promiseFor(self::session((string) array_shift($this->logins)));
            }
            // The first check is answered 503, and another user signs in before the retry.
            if ($this->sentTo('/api/v1/authz/check') === 1) {
                $client->login('b@example.test', 'pw');

                return Create::promiseFor(new Response(503));
            }

            return Create::promiseFor(new Response(200, [], '{"allowed":true}'));
        };
        $client = new AxiamClient(self::BASE, 'acme', transportHandler: $handler, restOnly: true);
        $client->login('a@example.test', 'pw');

        try {
            $client->checkAccess('read', 'r-1');
            self::fail('the retry was sent under the new session');
        } catch (AuthError) {
        }
        self::assertSame(1, $this->sentTo('/api/v1/authz/check'));
    }

    /** @return iterable<string, array{int|string}> */
    public static function logoutAnswers(): iterable
    {
        yield '204' => [204];
        yield '500' => [500];
        yield 'timeout' => ['timeout'];
        yield 'access cookie gone' => ['gone'];
    }

    /** @dataProvider logoutAnswers */
    public function testLogoutClearsWhateverTheServerAnswers(int|string $answer): void
    {
        $this->logoutAnswer = $answer === 'gone' ? 204 : $answer;
        $client = $this->client();
        $client->login('a@example.test', 'pw');
        if ($answer === 'gone') {
            self::sessionOf($client)->cookieJar()->clear('api.test', '/', 'axiam_access');
        }

        try {
            $client->logout();
        } catch (\Throwable) {
        }

        self::assertSame([], self::jar($client));
        self::assertNull(self::sessionOf($client)->csrfToken());
        try {
            $client->checkAccess('read', 'r-1');
            self::fail('an authenticated call after logout succeeded');
        } catch (AuthError) {
        }
        self::assertSame(0, $this->sentTo('/api/v1/authz/check'));
    }
}
