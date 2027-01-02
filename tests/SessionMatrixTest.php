<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AxiamException;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\RetryEvent;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Management\Manifest\ManagementManifest;
use Axiam\Sdk\Opaque\OpaqueLibrary;
use Axiam\Sdk\Session;
use Axiam\Sdk\Tests\Fakes\FakeOpaqueNative;
use GuzzleHttp\Cookie\SetCookie;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * The session matrix (CONTRACT.md §9 rules 6, 8, 9 and 10, §16, §17.1, §18.1), one test per
 * row. Two operations overlap the way they do in a PHP runtime with coroutines: each runs in a
 * `Fiber`, and the test's transport suspends that fiber while a request is on the wire. The test
 * decides when it is answered; nothing sleeps.
 */
final class SessionMatrixTest extends TestCase
{
    private const BASE = 'https://api.test';
    private const TENANT_ID = '11111111-1111-4111-8111-111111111111';
    private const ORG_ID = '22222222-2222-4222-8222-222222222222';
    private const REFRESH = '/api/v1/auth/refresh';
    private const LOGIN = '/api/v1/auth/login';
    private const LOGOUT = '/api/v1/auth/logout';
    private const CHECK = '/api/v1/authz/check';

    /** @var list<RequestInterface> */
    private array $sent = [];

    /** @var list<array<string,mixed>> */
    private array $options = [];

    /** @var array<string,int> how many of the next requests to a path are held */
    private array $hold = [];

    /** @var array<string,list<Response|\Throwable>> scripted answers, used before the default */
    private array $script = [];

    protected function tearDown(): void
    {
        OpaqueLibrary::setForTests(null);
    }

    // -- the server -----------------------------------------------------------

    /** @param array<string,mixed> $claims */
    private static function token(string $who, array $claims = []): string
    {
        $part = static fn (array $v): string => rtrim(strtr(base64_encode((string) json_encode($v)), '+/', '-_'), '=');

        return $part(['alg' => 'EdDSA']) . '.' . $part($claims + [
            'sub' => $who, 'tenant_id' => self::TENANT_ID, 'org_id' => self::ORG_ID, 'jti' => $who, 'exp' => 9999999999,
        ]) . '.sig';
    }

    /** @param array<string,mixed> $body */
    private static function session(string $who, ?array $body = null, ?string $token = null): Response
    {
        return new Response(200, [
            'Set-Cookie' => [
                'axiam_access=' . ($token ?? self::token($who)) . '; Path=/; Max-Age=900',
                'axiam_refresh=r-' . $who . '; Path=/api/v1/auth/refresh; Max-Age=2592000',
            ],
            'X-CSRF-Token' => 'csrf-' . $who,
        ], (string) json_encode($body ?? [
            'user' => ['id' => $who, 'organization_level' => true],
            'user_id' => $who,
            'session_id' => $who,
            'redirect_uri' => 'https://app.test/',
            'expires_in' => 900,
            'access_token' => self::token($who),
            'refresh_token' => 'r-' . $who,
        ]));
    }

    /** An answer of the earlier session that tries to write credentials. */
    private static function stale(int $status, string $body = '{}'): Response
    {
        return new Response($status, [
            'Set-Cookie' => ['axiam_access=' . self::token('stale') . '; Path=/', 'axiam_refresh=r-stale; Path=/api/v1/auth/refresh'],
            'X-CSRF-Token' => 'csrf-stale',
        ], $body);
    }

    private function handler(): \Closure
    {
        return function (RequestInterface $request, array $options): PromiseInterface {
            $this->sent[] = $request;
            $this->options[] = $options;
            $path = $request->getUri()->getPath();
            if (($this->hold[$path] ?? 0) > 0 && \Fiber::getCurrent() !== null) {
                $this->hold[$path]--;
                $answer = \Fiber::suspend($path);
            } else {
                $answer = isset($this->script[$path]) && $this->script[$path] !== []
                    ? array_shift($this->script[$path])
                    : $this->answer($request);
            }

            return $answer instanceof \Throwable ? Create::rejectionFor($answer) : Create::promiseFor($answer);
        };
    }

    private function answer(RequestInterface $request): Response
    {
        $body = json_decode((string) $request->getBody(), true);
        $path = $request->getUri()->getPath();

        return match (true) {
            $path === self::LOGIN => self::session(explode('@', (string) ($body['username_or_email'] ?? 'a@x'))[0]),
            $path === self::REFRESH => self::session('a'),
            $path === self::LOGOUT => new Response(204),
            str_starts_with($path, '/api/v1/authz/') => new Response(200, [], '{"allowed":true,"results":[{"allowed":true}]}'),
            str_contains($path, 'openid-configuration') => new Response(200, [], (string) json_encode([
                'issuer' => self::BASE, 'authorization_endpoint' => self::BASE . '/oauth2/authorize',
                'token_endpoint' => self::BASE . '/oauth2/token', 'jwks_uri' => self::BASE . '/oauth2/jwks',
                'device_authorization_endpoint' => self::BASE . '/oauth2/device_authorization',
                'backchannel_authentication_endpoint' => self::BASE . '/oauth2/bc-authorize',
                'response_types_supported' => ['code'], 'userinfo_endpoint' => self::BASE . '/oauth2/userinfo',
                'revocation_endpoint' => self::BASE . '/oauth2/revoke', 'introspection_endpoint' => self::BASE . '/oauth2/introspect',
                'end_session_endpoint' => self::BASE . '/oauth2/logout', 'scopes_supported' => ['openid'], 'claims_supported' => ['sub'], 'grant_types_supported' => ['authorization_code'],
                'token_endpoint_auth_methods_supported' => ['client_secret_post'], 'code_challenge_methods_supported' => ['S256'], 'subject_types_supported' => ['public'],
                'id_token_signing_alg_values_supported' => ['EdDSA'],
            ])),
            default => new Response(200, [], '{"items":[],"total":0}'),
        };
    }

    /** @param array<string,mixed> $extra */
    private function client(array $extra = []): AxiamClient
    {
        return new AxiamClient(...($extra + [
            'baseUrl' => self::BASE, 'tenant' => 'acme', 'orgSlug' => 'org', 'transportHandler' => $this->handler(), 'restOnly' => true,
            'oidcClientId' => 'app', 'oidcClientSecret' => bin2hex(random_bytes(16)), 'oidcTenantId' => self::TENANT_ID,
        ]));
    }

    private function signedIn(array $extra = []): AxiamClient
    {
        $client = $this->client($extra);
        $client->login('a@x', 'pw');
        $this->sent = [];
        $this->options = [];

        return $client;
    }

    // -- fibers ---------------------------------------------------------------

    /** Starts `$operation` and runs it until it is waiting on a held request (or ends). */
    private static function start(\Closure $operation): \Fiber
    {
        $fiber = new \Fiber(static function () use ($operation): mixed {
            try {
                $operation();

                return null;
            } catch (\Throwable $e) {
                return $e;
            }
        });
        $fiber->start();

        return $fiber;
    }

    /** Answers the request the fiber waits on and returns what the operation threw, if anything. */
    private static function finish(\Fiber $fiber, mixed $answer = null): ?\Throwable
    {
        if ($fiber->isSuspended()) {
            $fiber->resume($answer);
        }
        for ($i = 0; !$fiber->isTerminated(); $i++) {
            self::assertLessThan(50, $i, 'the operation never finished');
            $fiber->resume();
        }

        return $fiber->getReturn();
    }

    // -- looking at the client ------------------------------------------------

    private static function sessionOf(AxiamClient $client): Session
    {
        $session = (new \ReflectionProperty($client, 'session'))->getValue($client);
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
        ksort($out);

        return $out;
    }

    /** @return array<string,string> */
    private static function jarOf(string $who): array
    {
        return ['axiam_access' => self::token($who), 'axiam_refresh' => 'r-' . $who];
    }

    private static function assertSignedInAs(string $who, AxiamClient $client): void
    {
        self::assertSame(self::jarOf($who), self::jar($client));
        self::assertSame('csrf-' . $who, self::sessionOf($client)->csrfToken());
    }

    private static function assertSignedOut(AxiamClient $client): void
    {
        self::assertSame([], self::jar($client));
        self::assertNull(self::sessionOf($client)->csrfToken());
        self::assertNull(self::sessionOf($client)->accessToken());
    }

    /** @return list<RequestInterface> */
    private function sentTo(string $path): array
    {
        return array_values(array_filter($this->sent, static fn (RequestInterface $r): bool => $r->getUri()->getPath() === $path));
    }

    /** @return list<string> */
    private function sentPaths(): array
    {
        return array_map(static fn (RequestInterface $r): string => $r->getUri()->getPath(), $this->sent);
    }

    private function noRefreshCarries(string $cookie): void
    {
        foreach ($this->sentTo(self::REFRESH) as $request) {
            self::assertStringNotContainsString($cookie, $request->getHeaderLine('Cookie'));
        }
    }

    private static function expireAccessCookie(AxiamClient $client): void
    {
        foreach (self::sessionOf($client)->cookieJar() as $cookie) {
            if ($cookie->getName() === 'axiam_access') {
                $cookie->setExpires(time() - 1);
            }
        }
    }

    // -- row 1 ----------------------------------------------------------------

    /** @return iterable<string, array{int}> */
    public static function statuses(): iterable
    {
        yield '200' => [200];
        yield '401' => [401];
    }

    /** @dataProvider statuses */
    public function testRow01RefreshAnsweredAfterAnotherLoginChangesNothing(int $status): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $leader = self::start(fn () => $client->refresh());
        $waiter = self::start(fn () => $client->refresh());

        $client->login('b@x', 'pw');
        $first = self::finish($leader, self::stale($status));

        self::assertInstanceOf(AuthError::class, $first);
        self::assertInstanceOf(AuthError::class, self::finish($waiter));
        self::assertSignedInAs('b', $client);
        self::assertCount(1, $this->sentTo(self::REFRESH));
    }

    // -- row 2 ----------------------------------------------------------------

    public function testRow02ARefreshNotYetSentNeverCarriesTheNextSessionsCookie(): void
    {
        $client = $this->signedIn();
        $refresh = self::sessionOf($client)->refreshIfNeeded();

        $client->login('b@x', 'pw');

        try {
            $refresh->wait();
            self::fail('the refresh of the earlier session succeeded');
        } catch (AuthError) {
        }
        $this->noRefreshCarries('r-b');
        self::assertCount(0, $this->sentTo(self::REFRESH));
        self::assertSignedInAs('b', $client);
    }

    // -- row 3 ----------------------------------------------------------------

    /** @return iterable<string, array{string}> */
    public static function endings(): iterable
    {
        yield 'logout' => ['logout'];
        yield 'close' => ['close'];
    }

    /** @dataProvider endings */
    public function testRow03NothingIsSentOrRestoredForARefreshNotYetSent(string $ending): void
    {
        $client = $this->signedIn();
        $refresh = self::sessionOf($client)->refreshIfNeeded();

        $client->{$ending}();

        try {
            $refresh->wait();
            self::fail('the refresh of an ended session succeeded');
        } catch (AuthError) {
        }
        self::assertCount(0, $this->sentTo(self::REFRESH));
        self::assertSignedOut($client);
    }

    /** @dataProvider endings */
    public function testRow03ARefreshInFlightRestoresNothing(string $ending): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $refresh = self::start(fn () => $client->refresh());
        $end = self::start(fn () => $client->{$ending}());

        $error = self::finish($refresh, self::session('stale'));
        self::finish($end);

        self::assertInstanceOf(AuthError::class, $error);
        self::assertSignedOut($client);
        self::assertCount(1, $this->sentTo(self::REFRESH));
    }

    // -- rows 4 and 5 ---------------------------------------------------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, string}> */
    public static function authenticatedCalls(): iterable
    {
        yield 'checkAccess' => [static fn (AxiamClient $c) => $c->checkAccess('read', 'r'), self::CHECK];
        yield 'management' => [static fn (AxiamClient $c) => $c->management()->users()->listItems(), '/api/v1/users'];
        yield 'account' => [static fn (AxiamClient $c) => $c->mfaEnroll(), '/api/v1/auth/mfa/enroll'];
    }

    /** @dataProvider authenticatedCalls */
    public function testRow04A401ForTheEarlierSessionIsNotRefreshedOrReplayed(\Closure $call, string $path): void
    {
        $client = $this->signedIn();
        $this->hold[$path] = 1;
        $request = self::start(fn () => $call($client));

        $client->login('b@x', 'pw');
        $error = self::finish($request, new Response(401));

        self::assertInstanceOf(AuthError::class, $error);
        self::assertCount(1, $this->sentTo($path));
        self::assertCount(0, $this->sentTo(self::REFRESH));
        self::assertSignedInAs('b', $client);
    }

    /** @dataProvider authenticatedCalls */
    public function testRow05NoReplayAfterALoginBetweenTheRefreshAndTheReplay(\Closure $call, string $path): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $this->script[$path] = [new Response(401)];
        $request = self::start(fn () => $call($client));

        $client->login('b@x', 'pw');
        $error = self::finish($request, self::session('a'));

        self::assertInstanceOf(AuthError::class, $error);
        self::assertCount(1, $this->sentTo($path));
        self::assertSignedInAs('b', $client);
    }

    /**
     * The narrow window: the refresh has succeeded and its callers were told, and the login
     * completes before the replay goes out.
     */
    public function testRow05TheSessionIsCheckedImmediatelyBeforeTheReplay(): void
    {
        $client = $this->signedIn();
        $this->script['/api/v1/users'] = [new Response(401)];
        // The first caller of the shared refresh: what it does runs before any replay. The login
        // is adopted there without a request of its own, which would run the queued replay
        // before the login had completed.
        self::sessionOf($client)->refreshIfNeeded()->then(static function () use ($client): void {
            $signIn = self::sessionOf($client)->beginSignIn();
            $signIn->options()['cookies']->extractCookies(new \GuzzleHttp\Psr7\Request('POST', self::BASE . self::LOGIN), self::session('b'));
            $signIn->adopt(self::session('b'));
        });
        $http = (new \ReflectionProperty($client, 'authzHttp'))->getValue($client);
        \assert($http instanceof \GuzzleHttp\Client);
        $request = $http->getAsync('/api/v1/users');

        try {
            $request->wait();
            self::fail('the request was replayed under the new session');
        } catch (AuthError) {
        }
        self::assertCount(1, $this->sentTo('/api/v1/users'));
        self::assertCount(1, $this->sentTo(self::REFRESH));
        self::assertSignedInAs('b', $client);
    }

    public function testRows04And05OverGrpc(): void
    {
        foreach (['withRefreshRetry', 'getUserInfoWithRefreshRetry'] as $method) {
            foreach ([4, 5] as $row) {
                $this->sent = [];
                $client = $this->signedIn();
                $dispatcher = (new \ReflectionProperty($client, 'authzDispatcher'))->getValue($client);
                $calls = 0;
                $rpc = function () use ($client, $row, &$calls): never {
                    $calls++;
                    if ($row === 4) {
                        $client->login('b@x', 'pw');
                    } else {
                        $this->hold[self::REFRESH] = 1;
                    }
                    throw new AuthError('unauthenticated');
                };
                $call = self::start(fn () => (new \ReflectionMethod($dispatcher, $method))->invoke($dispatcher, $rpc));
                if ($row === 5) {
                    $client->login('b@x', 'pw');
                }

                self::assertInstanceOf(AuthError::class, self::finish($call, self::session('a')));
                self::assertSame(1, $calls, "$method row $row");
                self::assertCount($row === 4 ? 0 : 1, $this->sentTo(self::REFRESH), "$method row $row");
                self::assertSignedInAs('b', $client);
            }
        }
    }

    // -- row 6 ----------------------------------------------------------------

    /** @return iterable<string, array{Response|\Throwable}> */
    public static function lateLogoutAnswers(): iterable
    {
        yield '204' => [new Response(204)];
        yield '204 clearing cookies' => [new Response(204, ['Set-Cookie' => [
            'axiam_access=; Path=/; Max-Age=0', 'axiam_refresh=; Path=/api/v1/auth/refresh; Max-Age=0',
        ]])];
        yield '204 setting cookies' => [self::stale(204)];
        yield '500' => [new Response(500)];
        yield 'timeout' => [new ConnectException('timed out', new \GuzzleHttp\Psr7\Request('POST', self::LOGOUT))];
    }

    /** @dataProvider lateLogoutAnswers */
    public function testRow06ALogoutAnsweredLateLeavesTheNewSessionSignedIn(Response|\Throwable $answer): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGOUT] = 1;
        $logout = self::start(fn () => $client->logout());

        $client->login('b@x', 'pw');
        self::finish($logout, $answer);

        self::assertSignedInAs('b', $client);
        self::assertTrue($client->checkAccess('read', 'r'));
    }

    // -- row 7 ----------------------------------------------------------------

    /** @return iterable<string, array{Response|\Throwable}> */
    public static function failedLogoutAnswers(): iterable
    {
        yield '204' => [new Response(204)];
        yield '500' => [new Response(500)];
        yield 'timeout' => [new ConnectException('timed out', new \GuzzleHttp\Psr7\Request('POST', self::LOGOUT))];
    }

    /** @dataProvider failedLogoutAnswers */
    public function testRow07LogoutClearsAndLaterCallsMakeNoRequest(Response|\Throwable $answer): void
    {
        $client = $this->signedIn();
        self::expireAccessCookie($client);
        $this->script[self::LOGOUT] = [$answer];

        try {
            $client->logout();
        } catch (\Throwable) {
        }

        self::assertSignedOut($client);
        $this->sent = [];
        $calls = [
            static fn () => $client->checkAccess('read', 'r'),
            static fn () => $client->management()->users()->listItems(),
            static fn () => $client->mfaEnroll(),
            static fn () => $client->mfaConfirm('000000'),
            static fn () => $client->refresh(),
            static fn () => $client->listMyProviderLinks(),
            static fn () => $client->webauthnRegisterStart(),
            static fn () => $client->resendOwnVerification(),
        ];
        foreach ($calls as $index => $call) {
            try {
                $call();
                self::fail("call $index succeeded after logout");
            } catch (AuthError) {
            }
        }
        self::assertSame([], $this->sent);
    }

    // -- row 8 ----------------------------------------------------------------

    private const PEM_CERT = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    private const PEM_KEY = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";

    /**
     * Every way this SDK signs in: the path whose answer is held, the call, and the extra
     * constructor arguments it needs.
     *
     * @return iterable<string, array{string, \Closure(AxiamClient): mixed, 2?: array<string,mixed>}>
     */
    public static function signIns(): iterable
    {
        yield 'password' => [self::LOGIN, static fn (AxiamClient $c) => $c->login('b@x', 'pw')];
        yield 'mfa verify' => ['/api/v1/auth/mfa/verify', static fn (AxiamClient $c) => $c->verifyMfa(new Sensitive('t'), '000000')];
        yield 'mfa setup confirm' => ['/api/v1/auth/mfa/setup/confirm', static fn (AxiamClient $c) => $c->mfaSetupConfirm('t', '000000')];
        yield 'opaque' => ['/api/v1/auth/opaque/login/finish', static fn (AxiamClient $c) => $c->loginOpaque('b@x', 'pw')];
        yield 'passkey' => ['/api/v1/auth/webauthn/authenticate/finish', static fn (AxiamClient $c) => $c->webauthnAuthenticateFinish('s', '{"id":"k"}')];
        yield 'discoverable passkey' => ['/api/v1/auth/webauthn/authenticate/discoverable/finish', static fn (AxiamClient $c) => $c->webauthnDiscoverableFinish('s', '{"id":"k"}')];
        yield 'passkey setup' => ['/api/v1/auth/webauthn/setup/register/finish', static fn (AxiamClient $c) => $c->webauthnSetupRegisterFinish('t', 's', 'key', '{"id":"k"}')];
        yield 'sso oidc' => ['/api/v1/auth/federation/oidc/callback', static fn (AxiamClient $c) => $c->ssoComplete('s', 'c')];
        yield 'sso oauth2' => ['/api/v1/auth/federation/oauth2/callback', static fn (AxiamClient $c) => $c->ssoCompleteOauth2('s', 'c')];
        yield 'sso handoff' => ['/api/v1/auth/federation/handoff', static fn (AxiamClient $c) => $c->ssoCompleteHandoff('c')];
        yield 'device certificate' => ['/api/v1/auth/device', static fn (AxiamClient $c) => $c->authenticateDevice(), ['clientCert' => self::PEM_CERT, 'clientKey' => self::PEM_KEY]];
        yield 'client credentials' => ['/oauth2/token', static fn (AxiamClient $c) => $c->loginClientCredentials(adoptAsCredential: true)];
        yield 'device grant' => ['/oauth2/token', static fn (AxiamClient $c) => $c->deviceLogin(static fn () => null, adoptAsCredential: true, sleep: static fn () => null)];
    }

    /** @return array{string, \Closure(AxiamClient): mixed, array<string,mixed>} */
    private function prepare(string $path, \Closure $signIn, array $extra = []): array
    {
        if (str_contains($path, '/opaque/')) {
            OpaqueLibrary::setForTests(new FakeOpaqueNative());
        }

        return [$path, $signIn, $extra];
    }

    /** The successful answer of each sign-in's held request. */
    private static function signInAnswer(string $path, string $who): Response
    {
        return match ($path) {
            '/api/v1/auth/device' => new Response(200, [], (string) json_encode(['access_token' => self::token($who), 'token_type' => 'Bearer', 'expires_in' => 900])),
            '/oauth2/token' => new Response(200, [], (string) json_encode(['access_token' => self::token($who), 'token_type' => 'Bearer', 'expires_in' => 900])),
            default => self::session($who),
        };
    }

    private function scriptSignIn(string $path): void
    {
        $this->script['/api/v1/auth/opaque/login/start'] = [new Response(200, [], (string) json_encode([
            'ke2' => bin2hex('ke2'), 'mode' => 'required', 'opaque_session' => 's',
            'ksf' => 'argon2id', 'memory_kib' => 19456, 'iterations' => 2, 'parallelism' => 1,
        ]))];
        $this->script['/oauth2/device_authorization'] = [new Response(200, [], (string) json_encode([
            'device_code' => 'd', 'user_code' => 'u', 'verification_uri' => self::BASE . '/device', 'expires_in' => 600, 'interval' => 5,
        ]))];
    }

    /** @dataProvider signIns */
    public function testRow08ASignInAnsweredAfterLogoutOrCloseSignsNobodyIn(string $path, \Closure $signIn, array $extra = []): void
    {
        foreach (['logout', 'close'] as $ending) {
            $this->prepare($path, $signIn, $extra);
            $this->scriptSignIn($path);
            $client = $this->signedIn($extra);
            $this->hold[$path] = 1;
            $login = self::start(fn () => $signIn($client));
            self::assertTrue($login->isSuspended(), 'the sign-in did not reach ' . $path);

            $client->{$ending}();
            $error = self::finish($login, self::signInAnswer($path, 'b'));

            self::assertInstanceOf(AuthError::class, $error, $ending . ': ' . ($error?->getMessage() ?? 'no error'));
            self::assertSignedOut($client);
        }
    }

    /** @dataProvider signIns */
    public function testASignInSendsNothingOfThePreviousSession(string $path, \Closure $signIn, array $extra = []): void
    {
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $jar = self::sessionOf($client)->cookieJar();
        foreach (['axiam_csrf' => 'previous', 'axiam_fed_bind' => 'binding'] as $name => $value) {
            $jar->setCookie(new SetCookie(['Name' => $name, 'Value' => $value, 'Domain' => 'api.test', 'Path' => '/']));
        }
        $this->script[$path] = [self::signInAnswer($path, 'b')];

        $signIn($client);

        foreach ($this->sent as $request) {
            $sentPath = $request->getUri()->getPath();
            if ($sentPath !== $path && !str_ends_with($sentPath, '/opaque/login/start')) {
                continue;
            }
            $cookie = $request->getHeaderLine('Cookie');
            self::assertStringNotContainsString('axiam_access', $cookie, $sentPath);
            self::assertStringNotContainsString('axiam_refresh', $cookie, $sentPath);
            self::assertStringNotContainsString('axiam_csrf', $cookie, $sentPath);
            self::assertSame('', $request->getHeaderLine('X-CSRF-Token'), $sentPath);
            self::assertStringStartsNotWith('Bearer ', $request->getHeaderLine('Authorization'), $sentPath);
            // The setup token, the device certificate and /oauth2 calls carry no cookie at all.
            if (!str_contains($sentPath, '/webauthn/setup/') && !str_starts_with($sentPath, '/oauth2/') && $sentPath !== '/api/v1/auth/device') {
                self::assertSame('axiam_fed_bind=binding', $cookie, $sentPath);
            }
        }
    }

    /** @return iterable<string, array{Response, string}> */
    public static function lateChallenges(): iterable
    {
        foreach (['logout', 'login'] as $how) {
            yield 'mfa after ' . $how => [new Response(202, [], '{"mfa_required":true,"challenge_token":"c"}'), $how];
            yield 'setup after ' . $how => [new Response(403, [], '{"mfa_setup_required":true,"setup_token":"s"}'), $how];
        }
    }

    /** @dataProvider lateChallenges */
    public function testALateChallengeIsRefused(Response $answer, string $how): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGIN] = 1;
        $login = self::start(static fn () => $client->login('x@x', 'pw'));

        $how === 'logout' ? $client->logout() : $client->login('b@x', 'pw');

        self::assertInstanceOf(AuthError::class, self::finish($login, $answer));
    }

    public function testLoginOpaqueSurfacesTheMfaSetupBranch(): void
    {
        $path = '/api/v1/auth/opaque/login/finish';
        OpaqueLibrary::setForTests(new FakeOpaqueNative());
        $this->scriptSignIn($path);
        $this->script[$path] = [new Response(403, [], '{"mfa_setup_required":true,"setup_token":"s"}')];

        $result = $this->client()->loginOpaque('a@x', 'pw');

        self::assertTrue($result->mfaSetupRequired);
        self::assertSame('s', $result->setupToken?->reveal());
    }

    /** @dataProvider signIns */
    public function testASignInThatIsNotInterruptedSignsIn(string $path, \Closure $signIn, array $extra = []): void
    {
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $this->script[$path] = [self::signInAnswer($path, 'b')];

        $signIn($client);

        self::assertSame(self::token('b'), str_starts_with($path, '/oauth2/') ? $this->adopted($client) : self::sessionOf($client)->accessToken());
    }

    private function adopted(AxiamClient $client): ?string
    {
        return (new \ReflectionProperty(Session::class, 'adoptedAccessToken'))->getValue(self::sessionOf($client))?->reveal();
    }

    public function testRow08ALoginOvertakenByALaterOneFails(): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGIN] = 1;
        $first = self::start(fn () => $client->login('b@x', 'pw'));
        $client->login('c@x', 'pw');

        self::assertInstanceOf(AuthError::class, self::finish($first, self::session('b')));
        self::assertSignedInAs('c', $client);
    }

    // -- row 9 ----------------------------------------------------------------

    /** @dataProvider signIns */
    public function testRow09AnUnreadableAnswerLeavesTheEarlierSessionWhole(string $path, \Closure $signIn, array $extra = []): void
    {
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $this->script[$path] = [self::stale(200, 'not json')];

        try {
            $signIn($client);
            self::fail('an unreadable answer signed in');
        } catch (\Axiam\Sdk\Core\AxiamException) {
        }

        self::assertSignedInAs('a', $client);
        self::assertNull($this->adopted($client));
    }

    /** @return iterable<string, array{Response}> */
    public static function secondSteps(): iterable
    {
        yield 'mfa challenge' => [self::stale(202, '{"challenge_token":"c","mfa_required":true}')];
        yield 'mfa setup' => [self::stale(403, '{"mfa_setup_required":true,"setup_token":"s"}')];
    }

    /** @dataProvider secondSteps */
    public function testRow09ASecondStepAnswerLeavesTheEarlierSessionWhole(Response $answer): void
    {
        $client = $this->signedIn();
        $this->script[self::LOGIN] = [$answer];

        $client->login('b@x', 'pw');

        self::assertSignedInAs('a', $client);
    }

    // -- row 10 ---------------------------------------------------------------

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed}> */
    public static function otherCalls(): iterable
    {
        yield 'checkAccess' => [self::CHECK, static fn (AxiamClient $c) => $c->checkAccess('read', 'r')];
        yield 'management' => ['/api/v1/users', static fn (AxiamClient $c) => $c->management()->users()->listItems()];
        yield 'account' => ['/api/v1/auth/mfa/enroll', static fn (AxiamClient $c) => $c->mfaEnroll()];
        yield 'webauthn' => ['/api/v1/auth/webauthn/register/start', static fn (AxiamClient $c) => $c->webauthnRegisterStart()];
        yield 'webauthn setup' => ['/api/v1/auth/webauthn/setup/register/start', static fn (AxiamClient $c) => $c->webauthnSetupRegisterStart('t')];
        yield 'linking' => ['/api/v1/users/me/federation-links', static fn (AxiamClient $c) => $c->listMyProviderLinks()];
        yield 'public' => ['/api/v1/auth/federation/providers', static fn (AxiamClient $c) => $c->ssoProviders(orgSlug: 'org', tenantSlug: 'acme')];
    }

    /** @dataProvider otherCalls */
    public function testRow10ALateAnswerWritesNoCookieAndNoCsrfToken(string $path, \Closure $call): void
    {
        $client = $this->signedIn();
        $this->hold[$path] = 1;
        $request = self::start(fn () => $call($client));
        self::assertTrue($request->isSuspended());

        $client->login('b@x', 'pw');
        self::finish($request, self::stale(200, '{"items":[],"total":0,"links":[],"providers":[],"allowed":true}'));

        self::assertSignedInAs('b', $client);
    }

    public function testRow10AnAnswerToARequestSentWhileALoginRanIsIgnoredToo(): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGIN] = 1;
        $this->hold[self::CHECK] = 1;
        $login = self::start(fn () => $client->login('b@x', 'pw'));
        $check = self::start(fn () => $client->checkAccess('read', 'r'));

        self::finish($login, self::session('b'));
        self::finish($check, self::stale(200, '{"allowed":true}'));

        self::assertSignedInAs('b', $client);
    }

    // -- row 11 ---------------------------------------------------------------

    public function testRow11ADecisionOfTheEarlierSessionIsNotServedToTheNext(): void
    {
        $client = $this->signedIn(['decisionMemoTtlMs' => 5000.0]);
        $this->hold[self::LOGIN] = 1;
        $this->hold[self::CHECK] = 1;
        $check = self::start(fn () => $client->checkAccess('read', 'r'));
        $login = self::start(fn () => $client->login('b@x', 'pw'));

        self::finish($check, new Response(200, [], '{"allowed":true}'));
        self::finish($login, self::session('b'));
        $this->script[self::CHECK] = [new Response(200, [], '{"allowed":false}')];

        self::assertFalse($client->checkAccess('read', 'r'));
    }

    public function testRow11ACheckStillOpenWhenTheLoginIsAdoptedIsNotStored(): void
    {
        $client = $this->signedIn(['decisionMemoTtlMs' => 5000.0]);
        $this->hold[self::CHECK] = 1;
        $check = self::start(fn () => $client->checkAccess('read', 'r'));

        $client->login('b@x', 'pw');
        self::finish($check, new Response(200, [], '{"allowed":true}'));
        $this->script[self::CHECK] = [new Response(200, [], '{"allowed":false}')];

        self::assertFalse($client->checkAccess('read', 'r'));
    }

    public function testRow11ASuccessfulRefreshClearsTheMemo(): void
    {
        $client = $this->signedIn(['decisionMemoTtlMs' => 5000.0]);
        $client->checkAccess('read', 'r');
        // A refresh the middleware starts, not the public refresh().
        $this->script['/api/v1/users'] = [new Response(401)];
        $client->management()->users()->listItems();
        $this->script[self::CHECK] = [new Response(200, [], '{"allowed":false}')];

        self::assertFalse($client->checkAccess('read', 'r'));
    }

    // -- row 12 ---------------------------------------------------------------

    /** @return iterable<string, array{string}> */
    public static function changes(): iterable
    {
        yield 'login' => ['login'];
        yield 'logout' => ['logout'];
        yield 'close' => ['close'];
        yield 'tenant switch' => ['tenant'];
    }

    private static function change(AxiamClient $client, string $change): void
    {
        match ($change) {
            'login' => $client->login('b@x', 'pw'),
            'logout' => $client->logout(),
            'close' => $client->close(),
            'tenant' => $client->actingTenant('44444444-4444-4444-8444-444444444444'),
        };
    }

    private const PERMISSION = '{"id":"33333333-3333-4333-8333-333333333333","tenant_id":"t","action":"a","description":"d",'
        . '"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}';

    private static function manifest(): ManagementManifest
    {
        return ManagementManifest::builder()
            ->permission('p', 'docs:read', 'read', 'Read')
            ->role('viewer', 'viewer', 'Viewer')
            ->build();
    }

    /** @dataProvider changes */
    public function testRow12PlanStopsBeforeItsNextRequest(string $change): void
    {
        $client = $this->signedIn();
        $this->hold['/api/v1/permissions'] = 1;
        $plan = self::start(fn () => $client->management()->manifest()->plan(self::manifest()));
        self::assertTrue($plan->isSuspended());

        self::change($client, $change);
        $before = \count($this->sent);
        $error = self::finish($plan, new Response(200, [], '{"items":[],"total":0}'));

        self::assertInstanceOf(AuthError::class, $error);
        self::assertCount($before, $this->sent);
    }

    /** @dataProvider changes */
    public function testRow12ApplyStopsBeforeItsNextRequest(string $change): void
    {
        $client = $this->signedIn();
        $this->hold['/api/v1/permissions'] = 1;
        $report = null;
        $apply = self::start(function () use ($client, &$report): void {
            $report = $client->management()->manifest()->apply(self::manifest());
        });
        self::finish_to_write($apply);

        self::change($client, $change);
        $before = \count($this->sent);
        self::finish($apply, new Response(201, [], self::PERMISSION));

        self::assertNotNull($report);
        self::assertInstanceOf(AuthError::class, $report->failure);
        self::assertCount($before, $this->sent);
    }

    /** Resumes past the reads of `apply` until its first write is on the wire. */
    private function finish_to_write(\Fiber $apply): void
    {
        self::assertTrue($apply->isSuspended());
        $this->hold['/api/v1/permissions'] = 1;
        $apply->resume(new Response(200, [], '{"items":[],"total":0}'));
        self::assertTrue($apply->isSuspended(), 'apply did not reach its write');
        $write = $this->sent[\count($this->sent) - 1];
        self::assertSame('POST', $write->getMethod());
    }

    /** @dataProvider changes */
    public function testRow12ListingStopsBeforeItsNextPage(string $change): void
    {
        $client = $this->signedIn();
        $page = new Response(200, [], '{"items":[' . self::PERMISSION . '],"total":9}');
        $this->script['/api/v1/permissions'] = [$page, $page];
        $users = $client->management()->permissions();
        $walk = \Axiam\Sdk\Management\ManagementTransport::walk(static fn ($request) => $users->listItems($request));

        $before = 0;
        try {
            foreach ($walk as $ignored) {
                self::change($client, $change);
                $before = \count($this->sent);
            }
            self::fail('the listing went on');
        } catch (AuthError) {
        } catch (NetworkError $e) {
            self::assertSame('close', $change, $e->getMessage());
        }
        self::assertCount($before, $this->sent);
    }

    // -- row 13 ---------------------------------------------------------------

    /** @dataProvider signIns */
    public function testRow13RefreshWorksOnceTheAccessCookieHasExpired(string $path, \Closure $signIn, array $extra = []): void
    {
        if ($path === '/oauth2/token' || $path === '/api/v1/auth/device') {
            self::markTestSkipped('this sign-in issues no refresh token');
        }
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        // A client configured with slugs only.
        $client = $this->client(['orgSlug' => 'org', 'oidcTenantId' => null]);
        $this->script[$path] = [self::signInAnswer($path, 'b')];
        $signIn($client);
        self::expireAccessCookie($client);
        $this->script[self::REFRESH] = [self::session('b2')];

        $client->refresh();

        $refresh = $this->sentTo(self::REFRESH)[0];
        self::assertSame(['tenant_id' => self::TENANT_ID, 'org_id' => self::ORG_ID], json_decode((string) $refresh->getBody(), true));
        self::assertStringContainsString('r-b', $refresh->getHeaderLine('Cookie'));
        self::assertStringNotContainsString('axiam_access', $refresh->getHeaderLine('Cookie'));
        self::assertSignedInAs('b2', $client);
    }

    // -- row 14 ---------------------------------------------------------------

    /** @return iterable<string, array{string}> */
    public static function deadlinedCalls(): iterable
    {
        yield 'login' => ['login'];
        yield 'refresh' => ['refresh'];
        yield 'logout' => ['logout'];
    }

    /** @dataProvider deadlinedCalls */
    public function testRow14ASignInRefreshOrLogoutThatStallsItsBodyEnds(string $call): void
    {
        [$server, $port] = self::stallingServer();
        try {
            $curl = new CurlHandler();
            $stall = false;
            $deadline = null;
            $client = $this->client([
                'transportHandler' => function (RequestInterface $request, array $options) use (&$stall, &$deadline, $curl, $port): PromiseInterface {
                    if (!$stall) {
                        return $this->handler()($request, $options);
                    }
                    $deadline = $options['timeout'] ?? null;
                    self::assertNotNull($deadline, 'no total deadline on this request');
                    // The same request, to the server that sends headers and then nothing.
                    $uri = $request->getUri()->withScheme('http')->withHost('127.0.0.1')->withPort($port);

                    return $curl($request->withUri($uri), ['timeout' => 0.3, 'crypto_method' => null] + $options);
                },
            ]);
            $client->login('a@x', 'pw');
            $stall = true;

            try {
                match ($call) {
                    'login' => $client->login('b@x', 'pw'),
                    'refresh' => $client->refresh(),
                    'logout' => $client->logout(),
                };
                self::fail('a stalled answer was waited for to the end');
            } catch (\Axiam\Sdk\Core\AxiamException) {
            }
            self::assertSame(30.0, $deadline);
            if ($call === 'logout') {
                self::assertSignedOut($client);
            } else {
                self::assertSignedInAs('a', $client);
                // Nothing is left waiting: the next refresh is a new one.
                $stall = false;
                $client->refresh();
            }
        } finally {
            proc_terminate($server);
            proc_close($server);
        }
    }

    /** @return array{resource, int} */
    private static function stallingServer(): array
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        \assert(\is_resource($probe));
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);
        $code = '$s = stream_socket_server("tcp://127.0.0.1:' . $port . '"); echo "up\n"; $held = [];'
            . 'while ($c = stream_socket_accept($s, 20)) { fread($c, 65536); fwrite($c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"); $held[] = $c; }';
        $server = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w']], $pipes);
        \assert(\is_resource($server));
        fgets($pipes[1]);

        return [$server, $port];
    }

    // -- row 15 ---------------------------------------------------------------

    private static function cancelled(\Fiber $fiber): ?\Throwable
    {
        $fiber->throw(new \RuntimeException('cancelled'));
        self::assertTrue($fiber->isTerminated());

        return $fiber->getReturn();
    }

    public function testRow15ACancelledLoginChangesNothing(): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGIN] = 1;
        $login = self::start(fn () => $client->login('b@x', 'pw'));

        self::assertNotNull(self::cancelled($login));

        self::assertSignedInAs('a', $client);
        $client->refresh();
        self::assertCount(1, $this->sentTo(self::REFRESH));
    }

    public function testRow15ACancelledLogoutLeavesNoSession(): void
    {
        $client = $this->signedIn();
        $this->hold[self::LOGOUT] = 1;
        $logout = self::start(fn () => $client->logout());

        self::cancelled($logout);

        self::assertSignedOut($client);
    }

    public function testRow15ACancelledWaiterLeavesTheSharedRefreshRunning(): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $leader = self::start(fn () => $client->refresh());
        $waiter = self::start(fn () => $client->refresh());
        $other = self::start(fn () => $client->refresh());

        self::assertNotNull(self::cancelled($waiter));
        self::assertNull(self::finish($leader, self::session('a2')));
        self::assertNull(self::finish($other));

        self::assertSignedInAs('a2', $client);
        self::assertCount(1, $this->sentTo(self::REFRESH));
        $client->refresh();
        self::assertCount(2, $this->sentTo(self::REFRESH));
    }

    /** @return iterable<string, array{bool}> */
    public static function abandonments(): iterable
    {
        yield 'an exception thrown into it' => [true];
        yield 'destroyed' => [false];
    }

    /** @dataProvider abandonments */
    public function testRow15ACancelledLeaderReleasesTheGuard(bool $thrown): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $leader = self::start(fn () => $client->refresh());
        $waiter = self::start(fn () => $client->refresh());

        if ($thrown) {
            self::cancelled($leader);
        } else {
            unset($leader);
            gc_collect_cycles();
        }

        // The wire call ran on the leader's stack, so there is no outcome to hand over.
        self::assertInstanceOf(AuthError::class, self::finish($waiter));
        self::assertSignedInAs('a', $client);
        $client->refresh();
        self::assertCount(2, $this->sentTo(self::REFRESH));
    }

    // -- row 16 ---------------------------------------------------------------

    public function testRow16ARefusedRefreshIsNeitherLoopedNorReused(): void
    {
        $client = $this->signedIn();
        $this->script[self::REFRESH] = [new Response(401), new Response(401)];
        foreach ([1, 2] as $expected) {
            try {
                $client->refresh();
                self::fail('a refused refresh succeeded');
            } catch (AuthError) {
            }
            self::assertCount($expected, $this->sentTo(self::REFRESH));
        }
        $client->refresh();
        self::assertCount(3, $this->sentTo(self::REFRESH));
    }

    public function testRow16AfterADiscardedRefreshTheNextOneIsNew(): void
    {
        $client = $this->signedIn();
        $this->hold[self::REFRESH] = 1;
        $late = self::start(fn () => $client->refresh());
        $client->login('b@x', 'pw');
        self::finish($late, self::session('stale'));
        $this->script[self::REFRESH] = [self::session('b2')];

        $client->refresh();

        self::assertCount(2, $this->sentTo(self::REFRESH));
        self::assertSignedInAs('b2', $client);
    }

    // -- row 17 ---------------------------------------------------------------

    private function assertLogoutSentWith(string $who, int $index = 0): void
    {
        $logout = $this->sentTo(self::LOGOUT)[$index];
        self::assertSame('Bearer ' . self::token($who), $logout->getHeaderLine('Authorization'));
        self::assertSame('csrf-' . $who, $logout->getHeaderLine('X-CSRF-Token'));
        self::assertStringContainsString('axiam_access=' . self::token($who), $logout->getHeaderLine('Cookie'));
        self::assertSame(['session_id' => $who], json_decode((string) $logout->getBody(), true));
    }

    /** @return iterable<string, array{bool}> */
    public static function expiries(): iterable
    {
        yield 'cookie expired' => [true];
        yield 'token expired' => [false];
    }

    /** @dataProvider expiries */
    public function testRow17LogoutWithAnExpiredAccessTokenRefreshesAndLogsOut(bool $cookie): void
    {
        $client = $this->client();
        $this->script[self::LOGIN] = [$cookie ? self::session('a') : self::session('a', null, self::token('a', ['exp' => 1]))];
        $client->login('a@x', 'pw');
        if ($cookie) {
            self::expireAccessCookie($client);
        }
        $this->sent = [];
        $this->script[self::REFRESH] = [self::session('a2')];

        $client->logout();

        self::assertSame([self::REFRESH, self::LOGOUT], array_map(static fn (RequestInterface $r) => $r->getUri()->getPath(), $this->sent));
        self::assertStringContainsString('r-a', $this->sent[0]->getHeaderLine('Cookie'));
        $this->assertLogoutSentWith('a2');
        self::assertSignedOut($client);
    }

    public function testRow17ALogoutAnswered401RefreshesOnceAndLogsOutOnce(): void
    {
        $client = $this->signedIn();
        $this->script[self::LOGOUT] = [new Response(401), new Response(401)];
        $this->script[self::REFRESH] = [self::session('a2')];

        try {
            $client->logout();
            self::fail('the second refusal was not reported');
        } catch (AuthError) {
        }

        self::assertCount(1, $this->sentTo(self::REFRESH));
        self::assertCount(2, $this->sentTo(self::LOGOUT));
        $this->assertLogoutSentWith('a2', 1);
        self::assertSignedOut($client);
    }

    public function testRow17ARefusedRefreshIsAFailureAndNoLogoutIsSent(): void
    {
        $client = $this->signedIn();
        self::expireAccessCookie($client);
        $this->script[self::REFRESH] = [new Response(401)];

        try {
            $client->logout();
            self::fail('the refusal was not reported');
        } catch (AuthError) {
        }

        self::assertCount(0, $this->sentTo(self::LOGOUT));
        self::assertSignedOut($client);
    }

    /** @return iterable<string, array{int}> */
    public static function unconfirmedLogouts(): iterable
    {
        yield '200' => [200];
        yield '202' => [202];
    }

    /** @dataProvider unconfirmedLogouts */
    public function testRow17OnlyA204IsSuccess(int $status): void
    {
        $client = $this->signedIn();
        $this->script[self::LOGOUT] = [new Response($status)];

        try {
            $client->logout();
            self::fail('the logout was reported as done');
        } catch (AxiamException) {
        }
        self::assertSignedOut($client);
    }

    public function testRow17AFailedRefreshIsReported(): void
    {
        $client = $this->signedIn();
        self::expireAccessCookie($client);
        $this->script[self::REFRESH] = [new Response(500)];

        try {
            $client->logout();
            self::fail('the failure was not reported');
        } catch (NetworkError) {
        }
        self::assertCount(0, $this->sentTo(self::LOGOUT));
        self::assertSignedOut($client);
    }

    /** @return iterable<string, array{int}> */
    public static function inFlightAnswers(): iterable
    {
        yield '200' => [200];
        yield '401' => [401];
        yield '500' => [500];
    }

    /** @dataProvider inFlightAnswers */
    public function testRow17LogoutUsesTheRefreshAlreadyInFlight(int $status): void
    {
        $client = $this->signedIn();
        self::expireAccessCookie($client);
        $this->hold[self::REFRESH] = 1;
        $refresh = self::start(fn () => $client->refresh());
        $logout = self::start(fn () => $client->logout());
        self::assertTrue($logout->isSuspended(), 'logout did not wait for the refresh');
        self::assertCount(0, $this->sentTo(self::LOGOUT));

        self::assertInstanceOf(AuthError::class, self::finish($refresh, $status === 200 ? self::session('a2') : new Response($status)));
        $error = self::finish($logout);

        self::assertCount(1, $this->sentTo(self::REFRESH), 'the refresh token was presented twice');
        // Whatever the running refresh answered, the logout is sent once. After a failed one the
        // held token is used (its cookie has expired, the bearer has not).
        self::assertNull($error);
        if ($status === 200) {
            $this->assertLogoutSentWith('a2');
        } else {
            self::assertSame('Bearer ' . self::token('a'), $this->sentTo(self::LOGOUT)[0]->getHeaderLine('Authorization'));
        }
    }

    // -- row 18 ---------------------------------------------------------------

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed, string}> */
    public static function retriedCalls(): iterable
    {
        foreach (['429', '503', 'network'] as $failure) {
            foreach (['login', 'logout', 'close'] as $change) {
                yield "checkAccess $failure $change" => [$change, static fn (AxiamClient $c) => $c->checkAccess('read', 'r'), $failure, self::CHECK];
                yield "management $failure $change" => [$change, static fn (AxiamClient $c) => $c->management()->users()->listItems(), $failure, '/api/v1/users'];
            }
        }
    }

    /** @dataProvider retriedCalls */
    public function testRow18AWaitingRetryIsAbandoned(string $change, \Closure $call, string $failure, string $path): void
    {
        $client = null;
        // §19: the retry event is emitted before the wait.
        $client = $this->client(['telemetryHook' => function (object $event) use (&$client, $change): void {
            if ($event instanceof RetryEvent) {
                self::change($client, $change);
            }
        }]);
        $client->login('a@x', 'pw');
        $this->script[$path] = [match ($failure) {
            '429' => new Response(429),
            '503' => new Response(503),
            'network' => new ConnectException('down', new \GuzzleHttp\Psr7\Request('GET', $path)),
        }];
        $this->sent = [];

        try {
            $call($client);
            self::fail('the retry was sent');
        } catch (AuthError) {
        }
        self::assertCount(1, $this->sentTo($path));
    }

    /** @return iterable<string, array{string}> */
    public static function pollEndings(): iterable
    {
        yield 'logout' => ['logout'];
        yield 'close' => ['close'];
        yield 'login' => ['login'];
    }

    /** @dataProvider pollEndings */
    public function testRow18TheDeviceGrantStopsPolling(string $change): void
    {
        foreach ([false, true] as $duringRetry) {
            $this->sent = [];
            $this->scriptSignIn('/oauth2/token');
            $client = $this->signedIn();
            $pending = new Response(400, [], '{"error":"authorization_pending"}');
            $this->script['/oauth2/token'] = $duringRetry ? [new Response(503), $pending] : [$pending];
            $waits = 0;

            try {
                $client->deviceLogin(
                    static fn () => null,
                    adoptAsCredential: true,
                    sleep: function () use (&$waits, $client, $change, $duringRetry): void {
                        if (++$waits === ($duringRetry ? 99 : 2)) {
                            self::change($client, $change);
                        }
                    },
                    retrySleep: static function () use ($client, $change, $duringRetry): void {
                        if ($duringRetry) {
                            self::change($client, $change);
                        }
                    },
                );
                self::fail('the poll went on');
            } catch (AuthError) {
            }
            self::assertCount(1, $this->sentTo('/oauth2/token'), $duringRetry ? 'in-poll retry' : 'next round');
        }
    }

    /** @return iterable<string, array{string}> */
    public static function cibaEndings(): iterable
    {
        yield 'logout' => ['logout'];
        yield 'close' => ['close'];
    }

    /** @dataProvider cibaEndings */
    public function testRow18CibaStopsPolling(string $change): void
    {
        $client = $this->signedIn();
        $this->script['/oauth2/token'] = [new Response(400, [], '{"error":"authorization_pending"}')];
        $clock = new class (fn () => self::change($client, $change)) implements \Axiam\Sdk\Oidc\CibaClock {
            private int $waits = 0;

            public function __construct(private readonly \Closure $change)
            {
            }

            public function now(): float
            {
                return 0.0;
            }

            public function sleep(int $seconds): void
            {
                if (++$this->waits === 2) {
                    ($this->change)();
                }
            }
        };

        try {
            $client->cibaAwait(new \Axiam\Sdk\Oidc\CibaInitiateResponse(new Sensitive('req'), 600, 5, 0.0), clock: $clock);
            self::fail('the poll went on');
        } catch (AuthError) {
        }
        self::assertCount(1, $this->sentTo('/oauth2/token'));
    }

    // -- adopting a bearer credential is a login (rule 10) ---------------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed}> */
    public static function adoptions(): iterable
    {
        yield 'client credentials' => [static fn (AxiamClient $c) => $c->loginClientCredentials(adoptAsCredential: true)];
        yield 'device grant' => [static fn (AxiamClient $c) => $c->deviceLogin(static fn () => null, adoptAsCredential: true, sleep: static fn () => null)];
        yield 'native sign-in' => [static fn (AxiamClient $c) => $c->loginWithProviderIdToken('google', 'provider-token', 'raw-nonce', adoptAsCredential: true)];
    }

    /** @dataProvider adoptions */
    public function testAnAdoptedCredentialIsSentWithNothingOfTheSessionBefore(\Closure $adopt): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $this->script['/oauth2/token'] = [self::signInAnswer('/oauth2/token', 'b')];

        $adopt($client);
        $this->sent = [];
        $client->checkAccess('read', 'r');
        $client->management()->users()->delete(self::ORG_ID);

        foreach ($this->sent as $request) {
            self::assertStringNotContainsString('axiam_', $request->getHeaderLine('Cookie'));
            self::assertSame('', $request->getHeaderLine('X-CSRF-Token'));
            self::assertSame('Bearer ' . self::token('b'), $request->getHeaderLine('Authorization'));
        }
        self::assertSame([], self::jar($client));
        self::assertFalse(self::sessionOf($client)->canRefresh());
    }

    // -- a sign-in that fails is not a session change --------------------------

    /** @return iterable<string, array{Response}> */
    public static function failedSignIns(): iterable
    {
        yield 'MFA challenge' => [new Response(202, [], '{"mfa_required":true,"challenge_token":"t","available_methods":["totp"]}')];
        yield 'wrong password' => [new Response(401, [], '{}')];
        yield 'server error' => [new Response(500)];
    }

    /** @dataProvider failedSignIns */
    public function testARefreshInFlightSurvivesASignInThatFails(Response $answer): void
    {
        foreach (['answered while the login runs', 'answered after it'] as $order) {
            $client = $this->signedIn();
            $this->hold[self::REFRESH] = 1;
            $this->hold[self::LOGIN] = 1;
            $refresh = self::start(fn () => $client->refresh());
            $login = self::start(fn () => $client->login('b@x', 'pw'));

            if ($order === 'answered after it') {
                self::finish($login, $answer);
            }
            $error = self::finish($refresh, self::session('a2'));
            self::finish($login, $answer);

            self::assertNull($error, $order . ': ' . $error?->getMessage());
            self::assertSignedInAs('a2', $client);
        }
    }

    // -- a late 401 (rule 6d) --------------------------------------------------

    /** @dataProvider authenticatedCalls */
    public function testALate401ForAnEarlierTokenIsReplayedWithoutASecondRefresh(\Closure $call, string $path): void
    {
        $client = $this->signedIn();
        $this->script[self::REFRESH] = [self::session('a2')];
        $this->hold[$path] = 2;
        $first = self::start(fn () => $call($client));
        $second = self::start(fn () => $call($client));

        self::assertNull(self::finish($first, new Response(401)));
        self::assertNull(self::finish($second, new Response(401)));

        self::assertCount(1, $this->sentTo(self::REFRESH));
        self::assertCount(4, $this->sentTo($path));

        // A 401 on the current token still refreshes.
        $this->script[$path] = [new Response(401)];
        $call($client);
        self::assertCount(2, $this->sentTo(self::REFRESH));
    }

    public function testALate401OverGrpcIsReplayedWithoutASecondRefresh(): void
    {
        foreach (['withRefreshRetry', 'getUserInfoWithRefreshRetry'] as $method) {
            $this->sent = [];
            $client = $this->signedIn();
            $dispatcher = (new \ReflectionProperty($client, 'authzDispatcher'))->getValue($client);
            $this->script[self::REFRESH] = [self::session('a2')];
            $calls = 0;
            $rpc = function () use ($client, &$calls): mixed {
                if (++$calls > 1) {
                    return $this->grpcResult();
                }
                $client->refresh(); // the refresh another call's 401 started
                throw new AuthError('unauthenticated');
            };

            try {
                (new \ReflectionMethod($dispatcher, $method))->invoke($dispatcher, $rpc);
            } catch (\TypeError) {
                // getUserInfoWithRefreshRetry declares its result's type.
            }

            self::assertSame(2, $calls, $method);
            self::assertCount(1, $this->sentTo(self::REFRESH), $method);
        }
    }

    private function grpcResult(): mixed
    {
        return new \Axiam\Sdk\Grpc\Gen\GetUserInfoResponse();
    }

    // -- logout when the running refresh fails ---------------------------------

    /** @return iterable<string, array{Response|\Throwable}> */
    public static function failedRefreshes(): iterable
    {
        yield '401' => [new Response(401)];
        yield '500' => [new Response(500)];
        yield 'network' => [new ConnectException('down', new \GuzzleHttp\Psr7\Request('POST', self::REFRESH))];
    }

    /** @dataProvider failedRefreshes */
    public function testLogoutStillTriesTheHeldTokenWhenTheRunningRefreshFails(Response|\Throwable $answer): void
    {
        $reported = $answer instanceof Response && $answer->getStatusCode() === 401 ? AuthError::class : NetworkError::class;
        foreach ([204 => null, 401 => $reported] as $status => $expected) {
            $this->sent = [];
            $client = $this->signedIn();
            $this->hold[self::REFRESH] = 1;
            $this->script[self::LOGOUT] = [new Response($status)];
            $refresh = self::start(fn () => $client->refresh());
            $logout = self::start(fn () => $client->logout());

            self::finish($refresh, $answer);
            $error = self::finish($logout);

            self::assertCount(1, $this->sentTo(self::LOGOUT));
            $this->assertLogoutSentWith('a');
            self::assertCount(1, $this->sentTo(self::REFRESH));
            $expected === null ? self::assertNull($error) : self::assertInstanceOf($expected, $error);
            self::assertSignedOut($client);
        }
    }

    // -- a poll belongs to the session it started under ------------------------

    /** @return iterable<string, array{string}> */
    public static function sessionChanges(): iterable
    {
        yield 'login' => ['login'];
        yield 'tenant switch' => ['switch'];
        yield 'logout' => ['logout'];
    }

    private function changeSession(AxiamClient $client, string $change): void
    {
        match ($change) {
            'login' => $client->login('b@x', 'pw'),
            'switch' => self::sessionOf($client)->setActingTenant('33333333-3333-4333-8333-333333333333'),
            default => $client->logout(),
        };
    }

    /** @dataProvider sessionChanges */
    public function testAPollThatAdoptsNothingIsAbandonedOnAnySessionChange(string $change): void
    {
        foreach (['device', 'ciba'] as $grant) {
            foreach ([false, true] as $signedIn) {
                if (!$signedIn && $change !== 'login') {
                    continue;
                }
                $this->sent = [];
                $this->scriptSignIn('/oauth2/token');
                $client = $signedIn ? $this->signedIn() : $this->client();
                $pending = new Response(400, [], '{"error":"authorization_pending"}');
                $this->script['/oauth2/token'] = [$pending, $pending];
                $waits = 0;
                $onWait = function () use (&$waits, $client, $change): void {
                    if (++$waits === 2) {
                        $this->changeSession($client, $change);
                    }
                };

                try {
                    if ($grant === 'device') {
                        $client->deviceLogin(static fn () => null, sleep: $onWait);
                    } else {
                        $clock = new class ($onWait) implements \Axiam\Sdk\Oidc\CibaClock {
                            private int $now = 0;

                            public function __construct(private readonly \Closure $onWait)
                            {
                            }

                            public function now(): float
                            {
                                return $this->now;
                            }

                            public function sleep(int $seconds): void
                            {
                                $this->now += $seconds;
                                ($this->onWait)();
                            }
                        };
                        $client->cibaAwait(new \Axiam\Sdk\Oidc\CibaInitiateResponse(new Sensitive('req'), 600, 5, 0.0), clock: $clock);
                    }
                    self::fail("$grant: the poll went on after $change");
                } catch (AuthError) {
                }
                self::assertCount(1, $this->sentTo('/oauth2/token'), $grant . ($signedIn ? '' : ', no session'));
            }
        }
    }

    public function testAPollGoesOnAfterASignInThatFails(): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $this->script['/oauth2/token'] = [
            new Response(400, [], '{"error":"authorization_pending"}'),
            self::signInAnswer('/oauth2/token', 'b'),
        ];
        $this->script[self::LOGIN] = [new Response(401)];
        $waits = 0;

        $tokens = $client->deviceLogin(static fn () => null, sleep: function () use (&$waits, $client): void {
            if (++$waits === 2) {
                try {
                    $client->login('b@x', 'wrong');
                } catch (AuthError) {
                }
            }
        });

        self::assertSame(self::token('b'), $tokens->accessToken->reveal());
    }

    // -- logout of an adopted credential (rule 4) ------------------------------

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed, 2?: array<string,mixed>}> */
    public static function credentialsThatNameNoSessionOfTheirOwn(): iterable
    {
        yield 'device certificate' => ['/api/v1/auth/device', static fn (AxiamClient $c) => $c->authenticateDevice(), ['clientCert' => self::PEM_CERT, 'clientKey' => self::PEM_KEY]];
        yield 'client credentials' => ['/oauth2/token', static fn (AxiamClient $c) => $c->loginClientCredentials(adoptAsCredential: true)];
        yield 'device grant' => ['/oauth2/token', static fn (AxiamClient $c) => $c->deviceLogin(static fn () => null, adoptAsCredential: true, sleep: static fn () => null)];
    }

    /**
     * @dataProvider credentialsThatNameNoSessionOfTheirOwn
     *
     * @param array<string,mixed> $extra
     */
    public function testLogoutOfACredentialWithoutItsOwnSessionSendsNothing(string $path, \Closure $signIn, array $extra = []): void
    {
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $this->script[$path] = [self::signInAnswer($path, 'b')];
        $signIn($client);
        $this->sent = [];

        $client->logout();

        self::assertSame([], $this->sent);
        self::assertSignedOut($client);
    }

    public function testLogoutOfANativeSignInSendsItsToken(): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $this->script['/oauth2/token'] = [self::signInAnswer('/oauth2/token', 'b')];
        $client->loginWithProviderIdToken('google', 'provider-token', 'raw-nonce', adoptAsCredential: true);
        $this->sent = [];

        $client->logout();

        self::assertCount(1, $this->sent);
        self::assertSame('Bearer ' . self::token('b'), $this->sentTo(self::LOGOUT)[0]->getHeaderLine('Authorization'));
        self::assertSignedOut($client);
    }

    // -- a password or single-use proof is sent once (rule 1) ------------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, string}> */
    public static function proofCalls(): iterable
    {
        yield 'users.update' => [static fn (AxiamClient $c) => $c->management()->users()->update(self::ORG_ID, new \Axiam\Sdk\Management\Models\UpdateUserRequest(currentPassword: new Sensitive('wrong'))), '/api/v1/users/' . self::ORG_ID];
        yield 'users.reset_mfa' => [static fn (AxiamClient $c) => $c->management()->users()->resetMfa(self::ORG_ID, new Sensitive('wrong')), '/api/v1/users/' . self::ORG_ID . '/reset-mfa'];
        yield 'users.delete_mfa_method' => [static fn (AxiamClient $c) => $c->management()->users()->deleteMfaMethod(self::ORG_ID, self::ORG_ID, new Sensitive('wrong')), '/api/v1/users/' . self::ORG_ID . '/mfa-methods/' . self::ORG_ID];
        yield 'federation.oidc_callback' => [static fn (AxiamClient $c) => $c->management()->federation()->oidcCallback(\Axiam\Sdk\Management\Models\OidcCallbackRequest::fromArray(['code' => 'c', 'state' => 's', 'redirect_uri' => 'https://app.test/', 'config_id' => self::ORG_ID, 'nonce' => 'n'])), '/api/v1/federation/oidc/callback'];
        yield 'mfaConfirm' => [static fn (AxiamClient $c) => $c->mfaConfirm('000000'), '/api/v1/auth/mfa/confirm'];
        yield 'webauthnRegisterFinish' => [static fn (AxiamClient $c) => $c->webauthnRegisterFinish('s', 'key', '{"id":"k"}'), '/api/v1/auth/webauthn/register/finish'];
        yield 'startProviderLink' => [static fn (AxiamClient $c) => $c->startProviderLink(self::ORG_ID, 'https://app.test/', 'wrong'), '/api/v1/users/me/federation-links/start'];
        yield 'completeProviderLink' => [static fn (AxiamClient $c) => $c->completeProviderLink('s', 'c'), '/api/v1/users/me/federation-links/complete'];
        yield 'unlinkProvider' => [static fn (AxiamClient $c) => $c->unlinkProvider(self::ORG_ID, 'wrong'), '/api/v1/users/me/federation-links/' . self::ORG_ID];
    }

    /** @dataProvider proofCalls */
    public function testAPasswordOrProofIsSentOnceAndStartsNoRefresh(\Closure $call, string $path): void
    {
        $client = $this->signedIn();
        $this->script[$path] = [new Response(401, [], '{"error":"invalid_credentials","message":"wrong"}')];

        try {
            $call($client);
            self::fail('the 401 was swallowed');
        } catch (\Axiam\Sdk\Core\AxiamException) {
        }

        self::assertCount(1, $this->sentTo($path));
        self::assertCount(0, $this->sentTo(self::REFRESH));
    }

    // -- account operations refresh and replay once (rule 5) -------------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, string, Response}> */
    public static function replayedAccountCalls(): iterable
    {
        $ok = new Response(200, [], '{"totp_uri":"otpauth://x","secret_base32":"s","secret":"s","state_token":"s","challenge":{},"options":{},"links":[],"providers":[]}');
        yield 'mfaEnroll' => [static fn (AxiamClient $c) => $c->mfaEnroll(), '/api/v1/auth/mfa/enroll', $ok];
        yield 'resendOwnVerification' => [static fn (AxiamClient $c) => $c->resendOwnVerification(), 'RESEND_OWN_VERIFICATION_PATH', new Response(204)];
        yield 'webauthnRegisterStart' => [static fn (AxiamClient $c) => $c->webauthnRegisterStart(), '/api/v1/auth/webauthn/register/start', $ok];
        yield 'listMyProviderLinks' => [static fn (AxiamClient $c) => $c->listMyProviderLinks(), '/api/v1/users/me/federation-links', $ok];
    }

    /** @dataProvider replayedAccountCalls */
    public function testAnAccountCallIsRefreshedAndReplayedOnce(\Closure $call, string $path, Response $ok): void
    {
        if ($path[0] !== '/') {
            $path = (string) (new \ReflectionClassConstant(AxiamClient::class, $path))->getValue();
        }
        $client = $this->signedIn();
        $this->script[$path] = [new Response(401), $ok];

        $call($client);

        self::assertCount(2, $this->sentTo($path));
        self::assertCount(1, $this->sentTo(self::REFRESH));
    }

    // -- no redirect for a write (rule 2) --------------------------------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, string}> */
    public static function writes(): iterable
    {
        yield 'login' => [static fn (AxiamClient $c) => $c->login('b@x', 'pw'), self::LOGIN];
        yield 'mfa verify' => [static fn (AxiamClient $c) => $c->verifyMfa(new Sensitive('t'), '000000'), '/api/v1/auth/mfa/verify'];
        yield 'refresh' => [static fn (AxiamClient $c) => $c->refresh(), self::REFRESH];
        yield 'mfaConfirm' => [static fn (AxiamClient $c) => $c->mfaConfirm('000000'), '/api/v1/auth/mfa/confirm'];
        yield 'webauthnRegisterFinish' => [static fn (AxiamClient $c) => $c->webauthnRegisterFinish('s', 'key', '{"id":"k"}'), '/api/v1/auth/webauthn/register/finish'];
        yield 'users.delete' => [static fn (AxiamClient $c) => $c->management()->users()->delete(self::ORG_ID), '/api/v1/users/' . self::ORG_ID];
        yield 'checkAccess' => [static fn (AxiamClient $c) => $c->checkAccess('read', 'r'), '/api/v1/authz/check'];
        yield 'logout' => [static fn (AxiamClient $c) => $c->logout(), self::LOGOUT];
        yield 'client credentials' => [static fn (AxiamClient $c) => $c->loginClientCredentials(), '/oauth2/token'];
        yield 'startProviderLink' => [static fn (AxiamClient $c) => $c->startProviderLink(self::ORG_ID, 'https://app.test/', 'pw'), '/api/v1/users/me/federation-links/start'];
    }

    /** @dataProvider writes */
    public function testAWriteFollowsNoRedirect(\Closure $call, string $path): void
    {
        $client = $this->signedIn();
        // As often as the authorization check's own retry asks.
        $this->script[$path] = array_fill(0, 3, new Response(307, ['Location' => 'https://other.example' . $path]));

        try {
            $call($client);
            self::fail('the redirect was taken for an answer');
        } catch (\Axiam\Sdk\Core\AxiamException) {
        }

        if ($path !== self::CHECK) {
            self::assertCount(1, $this->sentTo($path));
        }
        foreach ($this->sent as $request) {
            self::assertSame('api.test', $request->getUri()->getHost());
        }
    }

    public function testAReadStillFollowsARedirect(): void
    {
        $client = $this->signedIn();
        $this->script['/api/v1/users'] = [new Response(302, ['Location' => self::BASE . '/api/v1/elsewhere'])];

        $client->management()->users()->listItems();

        self::assertCount(1, $this->sentTo('/api/v1/elsewhere'));
    }

    // -- a dropped reused connection re-sends no write (rule 2) ----------------

    /** @return iterable<string, array{\Closure(AxiamClient): mixed, \Closure(AxiamClient): mixed, string, int}> */
    public static function writesOnAReusedConnection(): iterable
    {
        $login = static fn (AxiamClient $c) => $c->login('a@x', 'pw');
        yield 'login after a login' => [$login, $login, 'POST /api/v1/auth/login', 2];
        yield 'refresh after a login' => [$login, static fn (AxiamClient $c) => $c->refresh(), 'POST /api/v1/auth/refresh', 1];
        yield 'users.delete after a read' => [static function (AxiamClient $c): void {
            $c->login('a@x', 'pw');
            $c->management()->users()->get('22222222-2222-4222-8222-222222222222');
        }, static fn (AxiamClient $c) => $c->management()->users()->delete(self::ORG_ID), 'DELETE /api/v1/users/' . self::ORG_ID, 1];
        yield 'login after a GET' => [static fn (AxiamClient $c) => $c->passwordResetContext('t'), $login, 'POST /api/v1/auth/login', 1];
    }

    /** @dataProvider writesOnAReusedConnection */
    public function testAWriteReachesTheServerOnceWhenAReusedConnectionDrops(\Closure $first, \Closure $second, string $request, int $expected): void
    {
        // Guzzle's own default handler, and each cURL handler a caller can supply.
        foreach ([null, new \GuzzleHttp\Handler\CurlHandler(), new \GuzzleHttp\Handler\CurlMultiHandler()] as $handler) {
            $this->assertDeliveredAs($expected, $request, $first, $second, $handler);
        }
    }

    private function assertDeliveredAs(int $expected, string $request, \Closure $first, \Closure $second, ?callable $handler): void
    {
        if (!\function_exists('curl_exec')) {
            self::markTestSkipped('needs ext-curl');
        }
        $log = (string) tempnam(sys_get_temp_dir(), 'axiam-resend');
        $process = proc_open(
            [PHP_BINARY, __DIR__ . '/Fixtures/reused-connection-server.php', $log],
            [1 => ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($process);

        try {
            $client = new AxiamClient(baseUrl: 'http://' . trim((string) fgets($pipes[1])), tenant: 'acme', orgSlug: 'org', restOnly: true, transportHandler: $handler);
            foreach ([$first, $second] as $call) {
                try {
                    $call($client);
                } catch (\Axiam\Sdk\Core\AxiamException) {
                }
            }
            $lines = file($log, FILE_IGNORE_NEW_LINES) ?: [];
        } finally {
            proc_terminate($process);
            proc_close($process);
            unlink($log);
        }

        self::assertCount($expected, array_keys($lines, $request, true), implode("\n", $lines));
    }

    // -- a sign-in without a session (rule 3) ----------------------------------

    /** @return iterable<string, array{list<string>}> */
    public static function noSession(): iterable
    {
        yield 'no cookie at all' => [[]];
        yield 'only a refresh cookie' => [['axiam_refresh=r-b; Path=/api/v1/auth/refresh']];
        yield 'an access cookie already expired' => [['axiam_access=x; Path=/; Max-Age=0']];
        yield 'an empty access cookie' => [['axiam_access=; Path=/']];
        yield 'the cookie of another host' => [['axiam_access=x; Path=/; Domain=other.example']];
    }

    /**
     * @dataProvider noSession
     *
     * @param list<string> $cookies
     */
    public function testASignInAnsweredWithoutASessionFailsAndKeepsTheOneHeld(array $cookies): void
    {
        foreach (self::signIns() as $name => $row) {
            [$path, $signIn] = $row;
            if ($path === '/api/v1/auth/device' || $path === '/oauth2/token') {
                continue;
            }
            $this->sent = [];
            $this->scriptSignIn($path);
            $this->prepare($path, $signIn);
            $client = $this->signedIn();
            $this->script[$path] = [new Response(200, $cookies === [] ? [] : ['Set-Cookie' => $cookies], (string) self::session('b')->getBody())];

            try {
                $signIn($client);
                self::fail("$name: signed in with no session");
            } catch (AuthError) {
            }

            self::assertSignedInAs('a', $client);
        }
    }

    // -- a success in flight at a session change (rule 6) ----------------------

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed}> */
    public static function polledSuccesses(): iterable
    {
        $request = static fn () => new \Axiam\Sdk\Oidc\CibaInitiateResponse(new Sensitive('req'), 600, 5, 0.0);
        $clock = static fn () => new class () implements \Axiam\Sdk\Oidc\CibaClock {
            public function now(): float
            {
                return 0.0;
            }

            public function sleep(int $seconds): void
            {
            }
        };

        foreach (['login', 'switch', 'logout'] as $change) {
            yield "device poll, $change" => [$change, static fn (AxiamClient $c) => $c->devicePoll('code')];
            yield "device login, $change" => [$change, static fn (AxiamClient $c) => $c->deviceLogin(static fn () => null, sleep: static fn () => null)];
            yield "ciba poll, $change" => [$change, static fn (AxiamClient $c) => $c->cibaPoll(new Sensitive('req'))];
            yield "ciba await, $change" => [$change, static fn (AxiamClient $c) => $c->cibaAwait($request(), clock: $clock())];
        }
    }

    /** @dataProvider polledSuccesses */
    public function testASuccessInFlightAtASessionChangeIsDropped(string $change, \Closure $poll): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $this->hold['/oauth2/token'] = 1;
        $fiber = self::start(fn () => $poll($client));
        self::assertTrue($fiber->isSuspended());

        $this->changeSession($client, $change);

        self::assertInstanceOf(AuthError::class, self::finish($fiber, self::signInAnswer('/oauth2/token', 'b')));
    }

    public function testATenantSwitchThereAndBackAbandonsAPoll(): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $client->actingTenant('22222222-2222-4222-8222-222222222222');
        $this->hold['/oauth2/token'] = 1;
        $fiber = self::start(fn () => $client->devicePoll('code'));
        $client->actingTenant('33333333-3333-4333-8333-333333333333');
        $client->actingTenant('22222222-2222-4222-8222-222222222222');

        self::assertInstanceOf(AuthError::class, self::finish($fiber, self::signInAnswer('/oauth2/token', 'b')));
    }

    public function testNamingTheSameTenantAgainIsNoSwitch(): void
    {
        $this->scriptSignIn('/oauth2/token');
        $client = $this->signedIn();
        $client->actingTenant('22222222-2222-4222-8222-222222222222');
        $this->hold['/oauth2/token'] = 1;
        $fiber = self::start(fn () => $client->devicePoll('code'));
        $client->actingTenant('22222222-2222-4222-8222-222222222222');

        self::assertNull(self::finish($fiber, self::signInAnswer('/oauth2/token', 'b')));
    }

    // -- row 24 (contract 1.77) ------------------------------------------------

    private const DISCOVERY = '/.well-known/openid-configuration';

    /**
     * Every sign-in whose session a logout ends at the server, with A's refresh answered during
     * and after that logout. The other credentials name no session: their logout sends nothing
     * ({@see self::testLogoutOfACredentialWithoutItsOwnSessionSendsNothing()}).
     *
     * @return iterable<string, array{bool, string, \Closure(AxiamClient): mixed, 3?: array<string,mixed>}>
     */
    public static function sessionsToEnd(): iterable
    {
        $kinds = array_diff_key(iterator_to_array(self::signIns()), iterator_to_array(self::credentialsThatNameNoSessionOfTheirOwn()));
        $kinds['native sign-in'] = ['/oauth2/token', static fn (AxiamClient $c) => $c->loginWithProviderIdToken('google', 'provider-token', 'raw-nonce', adoptAsCredential: true)];
        foreach ($kinds as $name => $kind) {
            yield $name . ', answered during the logout' => [true, ...$kind];
            yield $name . ', answered after the logout' => [false, ...$kind];
        }
    }

    /**
     * @dataProvider sessionsToEnd
     *
     * @param array<string,mixed> $extra
     */
    public function testRow24LogoutEndsTheSessionThatIsCurrentWhenItIsCalled(bool $during, string $path, \Closure $signIn, array $extra = []): void
    {
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $this->hold[self::REFRESH] = 1;
        $refresh = self::start(fn () => $client->refresh());
        self::assertTrue($refresh->isSuspended());
        $this->script[$path] = [self::signInAnswer($path, 'b')];
        $signIn($client);

        $this->hold[self::LOGOUT] = 1;
        $logout = self::start(fn () => $client->logout());
        self::assertCount(1, $this->sentTo(self::LOGOUT), 'logout waited for the refresh of the earlier session');
        if ($during) {
            self::assertInstanceOf(AuthError::class, self::finish($refresh, self::session('a2')));
        }
        self::assertNull(self::finish($logout, new Response(204)));
        if (!$during) {
            self::assertInstanceOf(AuthError::class, self::finish($refresh, self::session('a2')));
        }

        self::assertCount(1, $this->sentTo(self::REFRESH));
        $sent = $this->sentTo(self::LOGOUT);
        self::assertCount(1, $sent);
        self::assertSame('Bearer ' . self::token('b'), $sent[0]->getHeaderLine('Authorization'));
        self::assertSame(['session_id' => 'b'], json_decode((string) $sent[0]->getBody(), true));
        // An adopted token has no cookie session, so no cookie and no CSRF token either.
        $cookies = $path !== '/oauth2/token';
        self::assertSame($cookies ? 'csrf-b' : '', $sent[0]->getHeaderLine('X-CSRF-Token'));
        self::assertSame($cookies ? 'axiam_access=' . self::token('b') : '', $sent[0]->getHeaderLine('Cookie'));
        self::assertSignedOut($client);
    }

    // -- row 25 (contract 1.77) ------------------------------------------------
    // The two halves of a WebAuthn or an SSO sign-in are calls of the application; each finish is
    // a sign-in of its own that starts when it is called (§9 rule 10).

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed, string, string}> */
    public static function signInsOfSeveralRequests(): iterable
    {
        $kinds = [
            'opaque' => ['/api/v1/auth/opaque/login/start', static fn (AxiamClient $c) => $c->loginOpaque('a@x', 'pw'), 'required'],
            'opaque password fallback' => ['/api/v1/auth/opaque/login/start', static fn (AxiamClient $c) => $c->loginOpaque('a@x', 'pw'), 'optional'],
            'client credentials' => [self::DISCOVERY, static fn (AxiamClient $c) => $c->loginClientCredentials(adoptAsCredential: true), ''],
            'native sign-in' => [self::DISCOVERY, static fn (AxiamClient $c) => $c->loginWithProviderIdToken('google', 'provider-token', 'raw-nonce', adoptAsCredential: true), ''],
            'device grant' => [self::DISCOVERY, static fn (AxiamClient $c) => $c->deviceLogin(static fn () => null, adoptAsCredential: true, sleep: static fn () => null), ''],
        ];
        foreach ($kinds as $name => $kind) {
            foreach (['logout', 'close', 'login'] as $change) {
                yield $name . ', ' . $change => [...$kind, $change];
            }
        }
    }

    private function useFailingOpaque(): void
    {
        $native = new FakeOpaqueNative();
        $native->fail('login_finish');
        OpaqueLibrary::setForTests($native);
    }

    private static function opaqueStartAnswer(string $mode): Response
    {
        return new Response(200, [], (string) json_encode([
            'ke2' => bin2hex('ke2'), 'mode' => $mode, 'opaque_session' => 's',
            'ksf' => 'argon2id', 'memory_kib' => 19456, 'iterations' => 2, 'parallelism' => 1,
        ]));
    }

    /** @dataProvider signInsOfSeveralRequests */
    public function testRow25AnOvertakenSignInSendsNothingMore(string $first, \Closure $signIn, string $mode, string $change): void
    {
        $mode === 'optional' ? $this->useFailingOpaque() : OpaqueLibrary::setForTests(new FakeOpaqueNative());
        $this->scriptSignIn('/oauth2/token');
        $this->script['/oauth2/token'] = [self::signInAnswer('/oauth2/token', 'a')];
        $client = $this->signedIn();
        $this->hold[$first] = 1;
        $running = self::start(fn () => $signIn($client));
        self::assertTrue($running->isSuspended(), 'the sign-in did not reach ' . $first);

        $change === 'login' ? $client->login('b@x', 'pw') : $client->{$change}();
        $this->sent = [];
        $answer = $first === self::DISCOVERY
            ? $this->answer(new \GuzzleHttp\Psr7\Request('GET', self::BASE . self::DISCOVERY))
            : self::opaqueStartAnswer($mode);
        $error = self::finish($running, $answer);

        self::assertInstanceOf(AuthError::class, $error, $error?->getMessage() ?? 'no error');
        self::assertSame([], $this->sentPaths());
        $change === 'login' ? self::assertSignedInAs('b', $client) : self::assertSignedOut($client);
    }

    /** The password fallback is the sign-in `loginOpaque` started, not a later one. */
    public function testRow25TheOpaquePasswordFallbackKeepsItsPlaceInTheOrder(): void
    {
        $this->useFailingOpaque();
        $client = $this->signedIn();
        $start = '/api/v1/auth/opaque/login/start';
        $this->hold = [$start => 1, self::LOGIN => 2];
        $older = self::start(fn () => $client->loginOpaque('a@x', 'pw'));
        $newer = self::start(fn () => $client->login('b@x', 'pw'));
        $older->resume(self::opaqueStartAnswer('optional'));
        self::assertCount(2, $this->sentTo(self::LOGIN), 'the fallback was not sent');

        self::assertNull(self::finish($newer, self::session('b')));
        self::assertInstanceOf(AuthError::class, self::finish($older, self::session('a')));
        self::assertSignedInAs('b', $client);
    }

    /** @return iterable<string, array{string, \Closure(AxiamClient): mixed, 2?: array<string,mixed>}> */
    public static function everySignIn(): iterable
    {
        yield from self::signIns();
        yield 'native sign-in' => ['/oauth2/token', static fn (AxiamClient $c) => $c->loginWithProviderIdToken('google', 'provider-token', 'raw-nonce', adoptAsCredential: true)];
    }

    /**
     * @dataProvider everySignIn
     *
     * @param array<string,mixed> $extra
     */
    public function testRow25AClosedClientSendsNoSignIn(string $path, \Closure $signIn, array $extra = []): void
    {
        $this->prepare($path, $signIn, $extra);
        $this->scriptSignIn($path);
        $client = $this->signedIn($extra);
        $this->script[$path] = [self::signInAnswer($path, 'b')];
        $client->close();

        $error = self::finish(self::start(fn () => $signIn($client)));

        self::assertSame([], $this->sentPaths());
        self::assertInstanceOf(NetworkError::class, $error);
        self::assertSignedOut($client);
    }
}
