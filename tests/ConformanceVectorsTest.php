<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Auth\DpopRequest;
use Axiam\Sdk\Auth\DpopVerifier;
use Axiam\Sdk\Auth\InMemoryJtiStore;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Auth\RevocationFeed;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Management\Manifest\ChangeAction;
use Axiam\Sdk\Management\Manifest\ManagementManifest;
use Axiam\Sdk\Oidc\IdTokenValidator;
use Axiam\Sdk\Oidc\OidcClient;
use Axiam\Sdk\Oidc\OidcConfiguration;
use Axiam\Sdk\Reactor\ReactorAnswer;
use Axiam\Sdk\Reactor\ReactorConfig;
use Axiam\Sdk\Reactor\ReactorServer;
use Axiam\Sdk\Session;
use Axiam\Sdk\Ssf\SetVerificationError;
use Axiam\Sdk\Ssf\SsfReceiver;
use Axiam\Sdk\Tests\Fixtures\FakeReactorDelivery;
use Axiam\Sdk\Tests\Fixtures\FakeReactorTransport;
use Axiam\Sdk\Tests\Fixtures\RoutedHandler;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * The conformance vectors of contract 1.77 (`tests/Fixtures/conformance-vectors.json`), run
 * through the SDK's public entry points. A group or an `expect` this file does not know fails.
 */
final class ConformanceVectorsTest extends TestCase
{
    private const BASE = 'https://axiam.test';
    private const ID = '11111111-1111-4111-8111-111111111111';

    /** Every group of the file, with the `expect` values its test knows. */
    private const GROUPS = [
        'jws' => ['accept', 'refuse'],
        'dpop_algorithms' => ['accept', 'refuse'],
        'url_policy' => ['accept', 'refuse'],
        'authz_limits' => ['accept', 'refuse'],
        'manifest_grants' => [],
        'reactor_events' => ['accept', 'refuse', 'handle'],
        'management_ids' => ['accept', 'refuse'],
        'second_factor' => ['SecondFactorRequired', 'AuthzError', 'AuthError'],
        'introspection' => [],
        'possession' => ['accept', 'refuse'],
        'revocation_feed' => [],
        'guard_input' => [],
        'mailed_links' => [],
    ];

    public function testNoGroupOrExpectationIsUnknown(): void
    {
        $groups = self::vectors()['groups'];
        self::assertEqualsCanonicalizing(array_keys(self::GROUPS), array_keys($groups));
        foreach ($groups as $name => $group) {
            foreach ($group['cases'] as $case) {
                if (isset($case['expect'])) {
                    self::assertContains($case['expect'], self::GROUPS[$name], $name);
                }
            }
        }
    }

    /** @return array<string,mixed> */
    private static function vectors(): array
    {
        /** @var array<string,mixed> */
        return json_decode(
            (string) file_get_contents(__DIR__ . '/Fixtures/conformance-vectors.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
    }

    /** @return array<string,mixed> */
    private static function group(string $name): array
    {
        /** @var array<string,mixed> */
        return self::vectors()['groups'][$name];
    }

    /** A signed-in client over `$routes`. */
    private static function signedIn(RoutedHandler $routes): AxiamClient
    {
        $routes->on('POST', '/api/v1/auth/login', new \GuzzleHttp\Psr7\Response(
            200,
            ['Set-Cookie' => 'axiam_access=t0ken; Path=/'],
            (string) json_encode(['user' => ['id' => self::ID]]),
        ));
        $client = new AxiamClient(
            self::BASE,
            'acme',
            orgId: self::ID,
            oidcTenantId: self::ID,
            transportHandler: $routes,
            retryEnabled: false,
        );
        $client->login('admin@axiam.test', 'pw');

        return $client;
    }

    // -- manifest_grants (CONTRACT.md §27.6.1 item 5) ----------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function manifestGrantCases(): iterable
    {
        foreach (self::group('manifest_grants')['cases'] as $case) {
            // This SDK's manifest states no scopes.
            if (!isset($case['needs'])) {
                yield $case['name'] => [$case];
            }
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider manifestGrantCases
     */
    public function testManifestGrants(array $case): void
    {
        $group = self::group('manifest_grants');
        $roleId = (string) $group['role_id'];
        $permissionId = (string) $group['permission_id'];
        $stamp = ['created_at' => 'x', 'updated_at' => 'x', 'tenant_id' => self::ID];
        $permission = ['id' => $permissionId, 'action' => 'documents:read', 'description' => 'Read'] + $stamp;
        $role = ['id' => $roleId, 'name' => 'auditor', 'description' => 'Auditor', 'is_global' => false] + $stamp;
        $page = static fn (array $items): \GuzzleHttp\Psr7\Response => RoutedHandler::json(
            200,
            ['items' => $items, 'total' => count($items), 'offset' => 0, 'limit' => 50],
        );
        $held = $case['held'] === null ? [] : [[
            'effect' => $case['held']['effect'],
            'permission' => $permission,
            'scope_ids' => $case['held']['scope_ids'],
            'scopes' => [],
        ]];

        $routes = (new RoutedHandler())
            ->on('GET', '/api/v1/permissions', $page([$permission]))
            ->on('GET', '/api/v1/roles', $page([$role]))
            ->on('GET', "/api/v1/roles/{$roleId}/permissions", RoutedHandler::json(200, $held));
        foreach ($case['requests'] as $request) {
            $routes->on($request['method'], $request['path'], match ($request['answer']) {
                204 => new \GuzzleHttp\Psr7\Response(204),
                404 => RoutedHandler::json(404, ['error' => 'not_found', 'message' => 'gone']),
                403 => RoutedHandler::json(403, ['error' => 'authorization_denied', 'message' => 'no']),
            });
        }

        $client = self::signedIn($routes);
        $manifest = ManagementManifest::builder()
            ->permission('read', 'documents:read', 'Read')
            ->role('auditor', 'auditor', 'Auditor', grants: ['read' => $case['stated']['effect'] ?? null])
            ->build();

        $planned = null;
        foreach ($client->management()->manifest()->plan($manifest)->changes as $change) {
            if ($change->entity->key === 'auditor') {
                $planned = $change->action;
            }
        }
        $expected = match ($case['plan']) {
            'NoChange' => ChangeAction::Unchanged,
            'Update', 'Create' => ChangeAction::Update,
        };
        self::assertSame($expected, $planned, 'plan');

        $report = $client->management()->manifest()->apply($manifest);

        $writes = array_values(array_filter(
            $routes->requests,
            static fn (RequestInterface $r): bool => $r->getMethod() !== 'GET'
                && $r->getUri()->getPath() !== '/api/v1/auth/login',
        ));
        self::assertSame(
            array_map(static fn (array $r): string => $r['method'] . ' ' . $r['path'], $case['requests']),
            array_map(static fn (RequestInterface $r): string => $r->getMethod() . ' ' . $r->getUri()->getPath(), $writes),
        );
        foreach ($case['requests'] as $index => $request) {
            if (!isset($request['body'])) {
                continue;
            }
            $sent = json_decode((string) $writes[$index]->getBody(), true);
            $sent += ['effect' => 'allow', 'scope_ids' => []];
            sort($sent['scope_ids']);
            ksort($sent);
            $want = $request['body'];
            sort($want['scope_ids']);
            ksort($want);
            self::assertSame($want, $sent);
        }

        $last = $case['requests'] === [] ? 204 : $case['requests'][count($case['requests']) - 1]['answer'];
        self::assertSame($last === 204 || $last === 404, $report->isComplete(), 'outcome');
        if ($case['role_holds'] === 'neither') {
            self::assertStringContainsString('holds neither', (string) $report->failure?->getMessage());
        }
    }

    // -- reactor_events (CONTRACT.md §22.2, §22.3) --------------------------

    /** One reactor, and so one nonce store, is given every case in order. */
    public function testReactorEvents(): void
    {
        $group = self::group('reactor_events');
        $handled = 0;
        $transport = new FakeReactorTransport();
        $server = new ReactorServer(
            new ReactorConfig(
                tenantId: (string) $group['tenant_id'],
                signingKey: new Sensitive((string) hex2bin((string) $group['subkey_hex'])),
                reactorId: self::ID,
            ),
            $transport,
            static function () use (&$handled): ReactorAnswer {
                ++$handled;

                return ReactorAnswer::allow();
            },
            clock: static fn (): int => (int) $group['now'],
        );

        foreach ($group['cases'] as $case) {
            $body = '';
            foreach ($case['body_parts'] as $part) {
                $body .= str_repeat((string) base64_decode((string) $part['b64'], true), (int) $part['repeat']);
            }
            $delivery = new FakeReactorDelivery($body);
            $before = [$handled, count($transport->published)];
            $server->dispatchDelivery($delivery);
            $after = [$handled, count($transport->published)];

            $want = match ($case['expect']) {
                'handle' => [[$before[0] + 1, $before[1] + 1], 1, 0],
                'refuse' => [$before, 0, 1],
            };
            self::assertSame($want, [$after, $delivery->acks, $delivery->nacks], (string) $case['name']);
        }
    }

    // -- revocation_feed (CONTRACT.md §10.4 rule 3) --------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function revocationFeedCases(): iterable
    {
        foreach (self::group('revocation_feed')['cases'] as $case) {
            yield $case['name'] => [$case];
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider revocationFeedCases
     */
    public function testRevocationFeed(array $case): void
    {
        $held = (string) self::group('revocation_feed')['held_sid'];
        $routes = (new RoutedHandler())->on(
            'GET',
            RevocationFeed::FEED_PATH,
            RoutedHandler::json(200, ['alg' => 'SHA-256', 'ttl' => 900, 'revoked' => [RevocationFeed::entryFor($held)]]),
            new \GuzzleHttp\Psr7\Response((int) $case['status'], [], (string) $case['body']),
        );
        $feed = new RevocationFeed(
            new \GuzzleHttp\Client(['handler' => \GuzzleHttp\HandlerStack::create($routes)]),
            self::BASE,
        );
        $feed->refresh();
        $feed->refresh();

        $revoked = match ($case['set']) {
            'replaced' => $case['revoked'],
            'kept' => [$held, ...array_diff($case['revoked'], [$held])],
        };
        foreach ($revoked as $sid) {
            self::assertTrue($feed->isRevoked($sid), 'revoked ' . $sid);
        }
        foreach (array_diff($case['admitted'], $revoked) as $sid) {
            self::assertFalse($feed->isRevoked($sid), 'admitted ' . $sid);
        }
    }

    // -- jws (CONTRACT.md §12.4, §10.1, §12.7.3, §32.7) ----------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function jwsCases(): iterable
    {
        foreach (self::group('jws')['cases'] as $case) {
            yield $case['name'] => [$case];
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider jwsCases
     */
    public function testJws(array $case): void
    {
        $group = self::group('jws');
        $issuer = (string) $group['issuer'];
        $now = (int) $group['now'];
        $audience = (string) $group['audience'][$case['kind']];
        $jwks = RoutedHandler::json(200, $case['jwks']);
        $routes = (new RoutedHandler())
            ->on('GET', '/.well-known/openid-configuration', RoutedHandler::json(200, ['jwks_uri' => $issuer . '/oauth2/jwks']))
            ->on('GET', '/oauth2/jwks', $jwks);
        $http = new \GuzzleHttp\Client(['handler' => \GuzzleHttp\HandlerStack::create($routes)]);
        $verifier = new JwksVerifier(
            $http,
            $issuer,
            expectedIssuer: $issuer,
            expectedAudience: $audience,
            wallClock: static fn (): int => $now,
        );
        $token = (string) $case['token'];

        try {
            $accepted = match ($case['kind']) {
                'access_token' => $verifier->verify($token, (string) $group['tenant_id']) !== null,
                'id_token' => IdTokenValidator::checkClaims(
                    $verifier->verifyIdTokenSignature($token),
                    $issuer,
                    $audience,
                    (string) $group['nonce'],
                    nowSec: $now,
                ) !== [],
                'logout_token' => (new OidcClient(
                    $http,
                    $issuer,
                    new Session($issuer, 'acme', $http),
                    $verifier,
                    clientId: $audience,
                    clock: static fn (): int => $now,
                ))->verifyLogoutToken($token, self::configuration($issuer))->jti !== '',
                'set' => (new SsfReceiver(
                    $http,
                    $issuer,
                    $issuer,
                    $audience,
                    jwksUri: $issuer . '/oauth2/jwks',
                    clock: static fn (): int => $now,
                ))->verifySet($token)->jti !== '',
            };
        } catch (AuthError | SetVerificationError) {
            $accepted = false;
        }

        self::assertSame(
            match ($case['expect']) {
                'accept' => true,
                'refuse' => false,
            },
            $accepted,
        );
        if (str_contains((string) ($case['why'] ?? ''), 'no JWKS fetch')) {
            self::assertSame([], $routes->requests);
        }
    }

    private static function configuration(string $issuer, ?string $tokenEndpoint = null): OidcConfiguration
    {
        return new OidcConfiguration(
            issuer: $issuer,
            authorization_endpoint: $issuer . '/oauth2/authorize',
            token_endpoint: $tokenEndpoint ?? $issuer . '/oauth2/token',
            userinfo_endpoint: $issuer . '/oauth2/userinfo',
            jwks_uri: $issuer . '/oauth2/jwks',
            revocation_endpoint: $issuer . '/oauth2/revoke',
            introspection_endpoint: $issuer . '/oauth2/introspect',
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['EdDSA'],
            scopes_supported: ['openid'],
            token_endpoint_auth_methods_supported: ['client_secret_post'],
            claims_supported: ['sub'],
            grant_types_supported: [],
        );
    }

    // -- dpop_algorithms (CONTRACT.md §21.7.2) -------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function dpopCases(): iterable
    {
        foreach (self::group('dpop_algorithms')['cases'] as $case) {
            yield $case['name'] => [$case];
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider dpopCases
     */
    public function testDpopAlgorithms(array $case): void
    {
        $group = self::group('dpop_algorithms');
        try {
            $jkt = DpopVerifier::verifyProof(
                (string) $case['proof'],
                new DpopRequest(
                    (string) $group['method'],
                    (string) $group['url'],
                    (string) $group['access_token'],
                    nowUnix: (int) $group['now'],
                ),
                new InMemoryJtiStore(),
            );
        } catch (AuthError) {
            $jkt = null;
        }

        match ($case['expect']) {
            'accept' => self::assertSame($case['jkt'], $jkt),
            'refuse' => self::assertNull($jkt),
        };
    }

    // -- url_policy (§6) -------------------------------------------------------------

    /** @return iterable<string,array{string,array<string,mixed>}> */
    public static function urlPolicyCases(): iterable
    {
        $options = [
            'baseUrl', 'grpcTarget', 'revocationFeed', 'jwksVerifier', 'ssfBaseUrl', 'ssfJwksUri',
            'ssfDiscoveryUrl', 'discovered token_endpoint',
        ];
        foreach (self::group('url_policy')['cases'] as $case) {
            foreach ($options as $option) {
                // A scheme-less value is no URL; as a gRPC target it is opened with TLS.
                if ($option === 'grpcTarget' && ($case['scheme_less'] ?? false) === true) {
                    continue;
                }
                yield $option . ': ' . var_export($case['url'], true) => [$option, $case];
            }
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider urlPolicyCases
     */
    public function testUrlPolicy(string $option, array $case): void
    {
        $url = (string) $case['url'];
        $requests = [];
        $handler = static function (RequestInterface $request) use (&$requests) {
            $requests[] = $request;

            return \GuzzleHttp\Promise\Create::promiseFor(
                new \GuzzleHttp\Psr7\Response(400, [], '{"error":"invalid_client"}')
            );
        };
        $http = new \GuzzleHttp\Client(['handler' => \GuzzleHttp\HandlerStack::create($handler)]);

        $refused = false;
        try {
            match ($option) {
                'baseUrl' => new AxiamClient($url, 'acme', transportHandler: $handler),
                'grpcTarget' => new AxiamClient(self::BASE, 'acme', grpcTarget: $url, transportHandler: $handler),
                'revocationFeed' => new RevocationFeed($http, $url),
                'jwksVerifier' => new JwksVerifier($http, $url),
                'ssfBaseUrl' => new SsfReceiver($http, $url, 'i', 'a', jwksUri: self::BASE . '/jwks'),
                'ssfJwksUri' => new SsfReceiver($http, self::BASE, 'i', 'a', jwksUri: $url),
                'ssfDiscoveryUrl' => new SsfReceiver($http, self::BASE, 'i', 'a', discoveryUrl: $url),
                'discovered token_endpoint' => (new AxiamClient(
                    self::BASE,
                    'acme',
                    oidcClientId: 'c',
                    oidcClientSecret: 's',
                    oidcTenantId: self::ID,
                    transportHandler: $handler,
                ))->loginClientCredentials(configuration: self::configuration(self::BASE, $url)),
            };
        } catch (\InvalidArgumentException) {
            $refused = true;
        } catch (\Axiam\Sdk\Core\AxiamException $e) {
            // The stub's answer, or the refusal of a discovered endpoint before any request.
            $refused = $requests === [];
        }

        self::assertSame($case['expect'] === 'refuse', $refused);
        if ($refused) {
            self::assertSame([], $requests, 'a refused address gets no request');
        }
    }

    // -- introspection (§12.1) and possession (§10.3 rule 5) ---------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function introspectionCases(): iterable
    {
        yield from self::named('introspection');
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    private static function named(string $group): iterable
    {
        foreach (self::group($group)['cases'] as $case) {
            yield $case['name'] => [$case];
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider introspectionCases
     */
    public function testIntrospection(array $case): void
    {
        $routes = (new RoutedHandler())->on('POST', '/oauth2/introspect', RoutedHandler::json(200, $case['body']));
        $client = new AxiamClient(
            self::BASE,
            'acme',
            oidcClientId: 'c',
            oidcClientSecret: 's',
            oidcTenantId: self::ID,
            transportHandler: $routes,
        );
        $result = $client->introspect('t', configuration: self::configuration(self::BASE));

        $read = [
            'cnf' => $result->cnf,
            'aud' => $result->aud,
            'permissions' => $result->permissions === null ? null : array_map(
                static fn ($p): array => [
                    'resource_id' => $p->resourceId,
                    'resource_scopes' => $p->resourceScopes,
                    'exp' => $p->exp,
                ],
                $result->permissions,
            ),
        ];
        foreach ($case['present'] as $member => $value) {
            self::assertSame($value, $read[$member], $member);
        }
        foreach ($case['absent'] as $member) {
            self::assertNull($read[$member], $member);
        }
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function possessionCases(): iterable
    {
        yield from self::named('possession');
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider possessionCases
     */
    public function testPossession(array $case): void
    {
        // Both gRPC helpers, each on the verdict the server would send. A verdict without
        // `valid` is proto3's `false`; a `cnf` naming only unknown methods arrives empty.
        $verdict = $case['verdict'];
        $cnf = isset($verdict['cnf'])
            ? ['x5t#S256' => $verdict['cnf']['x5t#S256'] ?? null, 'jkt' => $verdict['cnf']['jkt'] ?? null]
            : null;
        $valid = $verdict['valid'] ?? false;
        $proofs = new \Axiam\Sdk\Auth\PresentedProofs(
            $case['proofs']['x5t#S256'] ?? null,
            $case['proofs']['jkt'] ?? null,
        );
        $helpers = [
            new \Axiam\Sdk\Auth\TokenValidation($valid, 's', self::ID, self::ID, 0, $cnf, 'Bearer'),
            new \Axiam\Sdk\Auth\TokenIntrospection(
                $valid, 's', self::ID, self::ID, 'i', 0, 0, 'j', '', 'c', 'Bearer', $cnf, [], '',
            ),
        ];

        foreach ($helpers as $helper) {
            $refused = false;
            try {
                $helper->verifyPossession($proofs);
            } catch (AuthError) {
                $refused = true;
            }
            self::assertSame($case['expect'] === 'refuse', $refused, $helper::class);
        }
    }

    // -- management_ids (§27.4 rule 2) -------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function managementIdCases(): iterable
    {
        foreach (self::group('management_ids')['cases'] as $case) {
            yield (string) var_export($case['value'], true) => [$case];
        }
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider managementIdCases
     */
    public function testManagementIds(array $case): void
    {
        $value = (string) $case['value'];
        $routes = new RoutedHandler();
        $client = self::signedIn($routes);
        if ($case['expect'] === 'accept') {
            $gone = new \GuzzleHttp\Psr7\Response(404, [], '{"error":"not_found"}');
            $routes->on('GET', '/api/v1/users/' . $value, $gone)
                ->on('DELETE', '/api/v1/users/' . $value, $gone)
                ->on('GET', '/uma2/rreg/resource_set/' . $value, $gone);
        }
        $before = count($routes->requests);

        $calls = [
            'users.get' => static fn () => $client->users()->get($value),
            'users.delete' => static fn () => $client->users()->delete($value),
            'uma read' => static fn () => $client->umaReadResource('pat', $value),
        ];
        foreach ($calls as $name => $call) {
            $refused = false;
            $sent = count($routes->requests);
            try {
                $call();
            } catch (\Axiam\Sdk\Core\AxiamException) {
                $refused = count($routes->requests) === $sent;
            }
            self::assertSame($case['expect'] === 'refuse', $refused, $name);
        }
        if ($case['expect'] === 'refuse') {
            self::assertCount($before, $routes->requests);
        }
    }

    // -- second_factor (§2, §5.2 rule 4, §38.1 rule 20) --------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function secondFactorCases(): iterable
    {
        yield from self::named('second_factor');
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider secondFactorCases
     */
    public function testSecondFactor(array $case): void
    {
        $answer = RoutedHandler::json((int) $case['status'], $case['body']);
        $reset = '/api/v1/users/' . self::ID . '/reset-mfa';
        $routes = (new RoutedHandler())
            ->on('POST', '/api/v1/auth/mfa/confirm', $answer)
            ->on('POST', $reset, $answer)
            ->on('POST', '/api/v1/users/me/federation-links/start', $answer)
            ->on('POST', '/api/v1/auth/refresh', new \GuzzleHttp\Psr7\Response(401));
        $client = self::signedIn($routes);

        $calls = [
            'mfaConfirm' => static fn () => $client->mfaConfirm('123456', 'pw'),
            'users.reset_mfa' => static fn () => $client->users()->resetMfa(self::ID, new Sensitive('pw')),
            'startProviderLink' => static fn () => $client->startProviderLink(self::ID, self::BASE . '/cb', 'pw'),
        ];
        foreach ($calls as $name => $call) {
            $sent = count($routes->requests);
            $thrown = null;
            try {
                $call();
            } catch (\Axiam\Sdk\Core\AxiamException $e) {
                $thrown = $e;
            }
            $short = $thrown === null ? 'none' : substr((string) strrchr($thrown::class, '\\'), 1);
            $expected = (string) $case['expect'];
            self::assertTrue(
                $expected === 'AuthzError' ? $thrown instanceof \Axiam\Sdk\Core\AuthzError
                    && $short !== 'SecondFactorRequired' : $short === $expected,
                $name . ' threw ' . $short,
            );
            self::assertCount($sent + 1, $routes->requests, $name . ': sent once, no refresh');
        }
    }

    // -- authz_limits (§11.2 rule 15) --------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function authzLimitCases(): iterable
    {
        yield from self::named('authz_limits');
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider authzLimitCases
     */
    public function testAuthzLimits(array $case): void
    {
        $value = (string) $case['value'];
        self::assertSame($case['utf8_bytes'], strlen($value));
        $routes = (new RoutedHandler())
            ->on('POST', '/api/v1/authz/check', RoutedHandler::json(200, ['allowed' => true]))
            ->on('POST', '/api/v1/authz/check/batch', RoutedHandler::json(200, ['results' => [['allowed' => true]]]));
        $client = self::signedIn($routes);
        $calls = [
            'action' => static fn () => $client->checkAccess($value, self::ID),
            'scope' => static fn () => $client->checkAccess('read', self::ID, $value),
            'batch action' => static fn () => $client->batchCheck([['action' => $value, 'resourceId' => self::ID]]),
        ];
        foreach ($calls as $name => $call) {
            $sent = count($routes->requests);
            try {
                $call();
                $refused = false;
            } catch (\Axiam\Sdk\Management\ValidationError) {
                $refused = true;
            }
            self::assertSame($case['expect'] === 'refuse', $refused, $name);
            self::assertCount($sent + ($refused ? 0 : 1), $routes->requests, $name);
        }
    }

    public function testAuthzBatchLimit(): void
    {
        $max = (int) self::group('authz_limits')['max_items'];
        $routes = (new RoutedHandler())->on(
            'POST',
            '/api/v1/authz/check/batch',
            RoutedHandler::json(200, ['results' => array_fill(0, $max, ['allowed' => true])]),
        );
        $client = self::signedIn($routes);
        $check = ['action' => 'read', 'resourceId' => self::ID];
        self::assertCount($max, $client->batchCheck(array_fill(0, $max, $check)));

        $sent = count($routes->requests);
        try {
            $client->batchCheck(array_fill(0, $max + 1, $check));
            self::fail('one check too many');
        } catch (\Axiam\Sdk\Management\ValidationError) {
            self::assertCount($sent, $routes->requests);
        }
    }

    // -- guard_input (§11.2 rule 16) ---------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function guardInputCases(): iterable
    {
        yield from self::named('guard_input');
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider guardInputCases
     */
    public function testGuardInput(array $case): void
    {
        $value = (string) base64_decode((string) $case['value_b64'], true);
        $routes = (new RoutedHandler())->on('GET', '/oauth2/jwks', RoutedHandler::json(200, ['keys' => [[
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'kid' => 'ed',
            'x' => rtrim(strtr(base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())), '+/', '-_'), '='),
        ]]]));
        $client = new AxiamClient(self::BASE, self::ID, transportHandler: $routes, expectedAudience: 'axiam:user');
        $responses = [];

        if ($case['where'] === 'resource_id') {
            $responses['enforcer'] = (new \Axiam\Sdk\AccessEnforcer($client))->enforceAccess(
                ['user_id' => self::ID, 'tenant_id' => self::ID, 'roles' => [], 'scopes' => []],
                new \Axiam\Sdk\Attributes\RequireAccess(action: 'read', resourceParam: 'id'),
                ['id' => $value],
            );
        } else {
            $request = \Symfony\Component\HttpFoundation\Request::create('/documents');
            if ($case['where'] === 'bearer_token') {
                $request->headers->set('Authorization', 'Bearer ' . $value);
            } else {
                $request->cookies->set('axiam_access', $value);
            }
            $responses['laravel'] = (new \Axiam\Sdk\Laravel\AxiamMiddleware($client, self::ID))
                ->handle(clone $request, static fn () => self::fail('admitted'));
            $kernel = new class implements \Symfony\Component\HttpKernel\HttpKernelInterface {
                public function handle(
                    \Symfony\Component\HttpFoundation\Request $request,
                    int $type = self::MAIN_REQUEST,
                    bool $catch = true,
                ): \Symfony\Component\HttpFoundation\Response {
                    return new \Symfony\Component\HttpFoundation\Response();
                }
            };
            $event = new \Symfony\Component\HttpKernel\Event\RequestEvent($kernel, clone $request, 1);
            (new \Axiam\Sdk\Symfony\AxiamAuthSubscriber($client, self::ID))->onKernelRequest($event);
            $responses['symfony'] = $event->getResponse();
        }

        foreach ($responses as $name => $response) {
            self::assertNotNull($response, $name);
            self::assertSame($case['status'], $response->getStatusCode(), $name);
            $body = json_decode((string) $response->getContent(), true);
            self::assertSame($case['error'], $body['error'] ?? null, $name);
        }
    }

    // -- mailed_links (§25.4 rule 4) ---------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function mailedLinkCases(): iterable
    {
        yield from self::named('mailed_links');
    }

    /**
     * @param array<string,mixed> $case
     *
     * @dataProvider mailedLinkCases
     */
    public function testMailedLinks(array $case): void
    {
        $link = \Axiam\Sdk\Account\MailedLink::fromUrl((string) $case['url']);

        self::assertSame($case['tenant_id'], $link->tenantId);
        self::assertSame($case['token'], $link->token->reveal());
    }
}
