<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\OAuthProtocolError;
use Axiam\Sdk\Oidc\IntrospectionResult;
use Axiam\Sdk\Oidc\OidcConfiguration;
use Axiam\Sdk\Oidc\OidcTokenSet;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * `oidcRefresh` / `loginClientCredentials` / `introspect` / `revoke` (CONTRACT.md
 * §12.1) — grant-specific form fields, the confidential-client requirement,
 * revocation idempotency, and the §9/§12.3 rule 3 single-flight-guard boundary: a 401
 * from `/oauth2/introspect` or `/oauth2/revoke` must NEVER trigger the §9 guard.
 */
final class OidcTokenOpsTest extends TestCase
{
    private const BASE_URL = 'https://api.test';
    private const TENANT = 'acme-tenant';
    private const CLIENT_ID = 'my-app';
    private const CLIENT_SECRET = 's3cr3t';
    private const TENANT_UUID = '22222222-2222-2222-2222-222222222222';

    /** Failure message for the §12.3 rule 3 / F-14 assertions below. */
    private const NO_REFRESH_MESSAGE = 'CONTRACT.md §12.3 rule 3: a 401 from an /oauth2/* endpoint must never '
        . 'reach the §9 single-flight refresh guard — the §12 transport carries no 401→refresh interceptor, '
        . 'so this MUST stay at zero /api/v1/auth/refresh calls (conformance-review F-14)';

    private function configuration(): OidcConfiguration
    {
        return new OidcConfiguration(
            issuer: self::BASE_URL,
            authorization_endpoint: self::BASE_URL . '/oauth2/authorize',
            token_endpoint: self::BASE_URL . '/oauth2/token',
            userinfo_endpoint: self::BASE_URL . '/oauth2/userinfo',
            jwks_uri: self::BASE_URL . '/oauth2/jwks',
            revocation_endpoint: self::BASE_URL . '/oauth2/revoke',
            introspection_endpoint: self::BASE_URL . '/oauth2/introspect',
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['EdDSA'],
            scopes_supported: ['openid'],
            token_endpoint_auth_methods_supported: ['client_secret_post'],
            claims_supported: ['sub'],
            grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
        );
    }

    /** @param array<int,Response> $queue */
    private function client(array $queue, bool $withSecret = true, ?array &$history = null): AxiamClient
    {
        $mock = new MockHandler($queue);
        $stack = HandlerStack::create($mock);
        if ($history !== null) {
            $stack->push(Middleware::history($history));
        }

        return new AxiamClient(
            self::BASE_URL,
            self::TENANT,
            oidcClientId: self::CLIENT_ID,
            oidcClientSecret: $withSecret ? self::CLIENT_SECRET : null,
            oidcTenantId: self::TENANT_UUID,
            transportHandler: $stack,
        );
    }

    /**
     * A RAW-callable transport, unlike {@see self::client()}'s `HandlerStack`-wrapped
     * one: `HandlerStack::create()` bakes its OWN `http_errors` middleware directly
     * around `axiam_auth`/`axiam_refresh` only when its base handler is a raw
     * callable. A `HandlerStack` passed AS that base handler (what {@see self::client()}
     * builds) carries its own nested `http_errors` that converts a 401 into an
     * exception one layer too early, before `RefreshMiddleware` ever sees the raw
     * response — see `Contract151DeviceAuthTest::rawHistoryTransport()`'s doc comment
     * and `Sec085GuardCredentialSubstitutionTest::clientWithHealthySession()` for the
     * same pattern. Needed here whenever a test must observe whether a 401 actually
     * reaches the §9 refresh guard.
     *
     * @param list<Response> $queue
     * @param list<array{request: RequestInterface}> $history
     */
    private function rawTransportClient(array $queue, array &$history): AxiamClient
    {
        $mock = new MockHandler($queue);
        $transport = static function (RequestInterface $request, array $options) use ($mock, &$history) {
            $history[] = ['request' => $request];

            return $mock($request, $options);
        };

        return new AxiamClient(
            self::BASE_URL,
            self::TENANT,
            oidcClientId: self::CLIENT_ID,
            oidcClientSecret: self::CLIENT_SECRET,
            oidcTenantId: self::TENANT_UUID,
            transportHandler: $transport,
            retryEnabled: false,
        );
    }

    // ===================================================================================
    // oidcRefresh
    // ===================================================================================

    public function testOidcRefreshHappyPathSendsRefreshTokenGrant(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'new-access', 'token_type' => 'Bearer', 'expires_in' => 900,
            ])),
        ], history: $history);

        $tokens = $client->oidcRefresh('the-refresh-token', configuration: $this->configuration());

        self::assertInstanceOf(OidcTokenSet::class, $tokens);
        self::assertSame('new-access', $tokens->accessToken->reveal());

        $body = (string) $history[0]['request']->getBody();
        parse_str($body, $form);
        self::assertSame('refresh_token', $form['grant_type']);
        self::assertSame('the-refresh-token', $form['refresh_token']);
        self::assertSame(self::CLIENT_ID, $form['client_id']);
        self::assertSame(self::CLIENT_SECRET, $form['client_secret']);
    }

    public function testOidcRefreshOmitsClientSecretForPublicClient(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'new-access', 'token_type' => 'Bearer', 'expires_in' => 900,
            ])),
        ], withSecret: false, history: $history);

        $client->oidcRefresh('the-refresh-token', configuration: $this->configuration());

        $body = (string) $history[0]['request']->getBody();
        parse_str($body, $form);
        self::assertArrayNotHasKey('client_secret', $form);
    }

    public function testOidcRefreshWithNarrowedScope(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'new-access', 'token_type' => 'Bearer', 'expires_in' => 900,
            ])),
        ], history: $history);

        $client->oidcRefresh('the-refresh-token', scope: 'profile', configuration: $this->configuration());

        parse_str((string) $history[0]['request']->getBody(), $form);
        self::assertSame('profile', $form['scope']);
    }

    /**
     * §12.1 (contract 1.60): the server intersects a grant's scopes with the client's
     * registration at every refresh, so a refresh may come back narrower than the grant —
     * without `openid`, and so without an ID token. The response's `scope` is the token
     * set's scope; nothing of the original grant's is carried over.
     */
    public function testARefreshResponseScopeReplacesTheGrantScope(): void
    {
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'new-access', 'token_type' => 'Bearer', 'expires_in' => 900,
                'refresh_token' => 'rotated', 'scope' => 'profile',
            ])),
        ]);

        // Granted `openid profile email`; the registration has since lost two of them.
        $tokens = $client->oidcRefresh('the-refresh-token', configuration: $this->configuration());

        self::assertSame('profile', $tokens->scope, 'the response scope, not the grant');
        self::assertNull($tokens->idToken, 'no openid, no ID token');
    }

    /**
     * §9/§12.1: `oidcRefresh` goes through the same guard primitive as the cookie-session
     * refresh path but in its own slot. A cookie-session refresh in flight must neither be
     * joined nor be waited on: `oidcRefresh` makes its own wire call and returns its own
     * result — never the foreign one.
     */
    public function testOidcRefreshIsNotBlockedByACookieSessionRefresh(): void
    {
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'new-access', 'token_type' => 'Bearer', 'expires_in' => 900,
            ])),
        ]);

        $sessionProp = new \ReflectionProperty(AxiamClient::class, 'session');
        $sessionProp->setAccessible(true);
        /** @var \Axiam\Sdk\Session $session */
        $session = $sessionProp->getValue($client);

        // Occupy the guard with a FOREIGN refresh whose underlying promise is already
        // fulfilled, but whose RefreshGuard::settle() -> then() clearing callback has
        // not yet run: per Promises/A+ (and Guzzle's own implementation), a then()
        // callback is always deferred to the next task-queue drain, never invoked
        // synchronously — so immediately after this call the guard slot is STILL
        // occupied. oidcRefresh's first attempt must observe that (ran=false), wait on
        // it (which drains the queue and frees the slot as a side effect), and retry
        // successfully rather than returning the foreign result.
        $busy = $session->refreshGuard(static fn () => \GuzzleHttp\Promise\Create::promiseFor('unrelated-cookie-session-refresh-result'));
        self::assertTrue($busy['ran'], 'the foreign refresh must itself acquire the guard first');

        $tokens = $client->oidcRefresh('the-refresh-token', configuration: $this->configuration());

        self::assertSame('new-access', $tokens->accessToken->reveal());
    }

    /**
     * §9 rule 2 / rule 5 (CONTRACT.md 1.5, F-06): if the guard is already busy with
     * ANOTHER `oidcRefresh` call presenting the SAME refresh token (same
     * `Session::REFRESH_KIND_OIDC` kind and key), a second concurrent caller must NOT issue its own wire call — it must share the first
     * call's single outcome. AXIAM refresh tokens are opaque, server-stored, and
     * single-use with rotation, so a second wire call here would replay an
     * already-consumed token and fail `invalid_grant`; the mock queue is left EMPTY
     * so any such second call fails the test immediately rather than silently
     * succeeding with a foreign response.
     */
    public function testOidcRefreshSharesTheResultWhenTheGuardIsAlreadyBusyWithAnotherOidcRefresh(): void
    {
        $history = [];
        $client = $this->client([], history: $history);

        $sessionProp = new \ReflectionProperty(AxiamClient::class, 'session');
        $sessionProp->setAccessible(true);
        /** @var \Axiam\Sdk\Session $session */
        $session = $sessionProp->getValue($client);

        // Simulate a concurrent oidcRefresh already occupying the guard under the
        // SAME "oidc" kind. As in the cookie-session busy test above, the underlying
        // promise is already fulfilled but its settle()->then() clearing callback has
        // not yet run (Promises/A+ callbacks are always deferred), so the guard slot
        // is still occupied immediately after this call returns.
        $leaderWire = ['access_token' => 'leader-access', 'token_type' => 'Bearer', 'expires_in' => 900];
        $leader = $session->refreshGuard(
            static fn () => \GuzzleHttp\Promise\Create::promiseFor($leaderWire),
            kind: \Axiam\Sdk\Session::REFRESH_KIND_OIDC,
            key: \Axiam\Sdk\Oidc\OidcClient::refreshFlightKey('the-refresh-token', self::TENANT_UUID),
        );
        self::assertTrue($leader['ran'], 'the leader oidcRefresh must itself acquire the guard first');

        $tokens = $client->oidcRefresh('the-refresh-token', configuration: $this->configuration());

        self::assertSame(
            'leader-access',
            $tokens->accessToken->reveal(),
            'the follower must receive the LEADER\'s outcome, not issue its own wire call',
        );
        self::assertCount(0, $history, 'no wire call should have been made — the outcome was shared from the in-flight oidcRefresh');
    }

    public function testOidcRefreshIsDistinctFromSessionRefresh(): void
    {
        // AxiamClient::refresh() (the §1 cookie-session path) and oidcRefresh() are
        // never merged/aliased (§12.1): refresh() with no access token still raises
        // its own AuthError, independent of any oidcRefresh() configuration.
        $client = $this->client([], withSecret: false);

        $this->expectException(AuthError::class);
        $client->refresh();
    }

    // ===================================================================================
    // loginClientCredentials
    // ===================================================================================

    public function testLoginClientCredentialsHappyPath(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'svc-access', 'token_type' => 'Bearer', 'expires_in' => 3600,
            ])),
        ], history: $history);

        $tokens = $client->loginClientCredentials(configuration: $this->configuration());

        self::assertSame('svc-access', $tokens->accessToken->reveal());
        self::assertNull($tokens->idToken, 'client_credentials requests no openid scope -> no id_token');

        $body = (string) $history[0]['request']->getBody();
        parse_str($body, $form);
        self::assertSame('client_credentials', $form['grant_type']);
        self::assertSame(self::CLIENT_ID, $form['client_id']);
        self::assertSame(self::CLIENT_SECRET, $form['client_secret']);
    }

    public function testLoginClientCredentialsWithScope(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'svc-access', 'token_type' => 'Bearer', 'expires_in' => 3600,
            ])),
        ], history: $history);

        $client->loginClientCredentials(scope: 'reports:read', configuration: $this->configuration());

        parse_str((string) $history[0]['request']->getBody(), $form);
        self::assertSame('reports:read', $form['scope']);
    }

    public function testLoginClientCredentialsWithoutSecretRaisesAuthError(): void
    {
        $client = $this->client([], withSecret: false);

        $this->expectException(AuthError::class);
        $client->loginClientCredentials(configuration: $this->configuration());
    }

    public function testLoginClientCredentialsAdoptAsCredentialUsesTokenOnSubsequentSameOriginCalls(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'adopted-access', 'token_type' => 'Bearer', 'expires_in' => 3600,
            ])),
            new Response(200, [], (string) json_encode(['allowed' => true])),
        ], history: $history);

        $client->loginClientCredentials(configuration: $this->configuration(), adoptAsCredential: true);
        $client->checkAccess('read', 'resource-1');

        // The SECOND request (checkAccess, over authzHttp) carries the adopted token.
        $authzRequest = $history[1]['request'];
        self::assertSame('Bearer adopted-access', $authzRequest->getHeaderLine('Authorization'));
    }

    /**
     * CONTRACT.md §6.1 rule 11 / C-12 N4.5: "Check client-credentials adoption the
     * same way [as the device credential]" — a `client_credentials` grant issues no
     * refresh token (RFC 6749 §4.4.3), so an adopted access token must never enter
     * the §9 cookie-session refresh guard either. Red on the unfixed code for the
     * identical reason as `Contract151DeviceAuthTest`'s device-credential twin:
     * `RefreshMiddleware` triggers `Session::refreshIfNeeded()` on ANY 401, and
     * `Session::accessToken()` falls back to the adopted token once no cookie session
     * exists.
     */
    public function testA401OnAnAdoptedClientCredentialsTokenNeverEntersTheRefreshGuard(): void
    {
        $adoptedJwt = self::jwtWithClaims([
            'sub' => 'svc-1',
            'tenant_id' => '11111111-1111-4111-8111-111111111111',
            'org_id' => '11111111-1111-4111-8111-111111111111',
        ]);

        $history = [];
        $client = $this->rawTransportClient([
            new Response(200, [], (string) json_encode([
                'access_token' => $adoptedJwt, 'token_type' => 'Bearer', 'expires_in' => 3600,
            ])),
            new Response(401, ['Content-Type' => 'application/json'], (string) json_encode(['message' => 'token expired'])),
            // Spares: let the unfixed code consume a well-formed refresh + retry
            // rather than blow up on an empty mock queue.
            new Response(200, [], (string) json_encode(['access_token' => 'refreshed', 'token_type' => 'Bearer', 'expires_in' => 900])),
            new Response(200, [], (string) json_encode(['allowed' => true])),
        ], $history);

        $client->loginClientCredentials(configuration: $this->configuration(), adoptAsCredential: true);

        try {
            $client->checkAccess('read', 'resource-1');
            self::fail('expected AuthError');
        } catch (AuthError $e) {
            self::assertStringNotContainsString(
                'token refresh failed',
                $e->getMessage(),
                'an adopted client-credentials token must never enter the §9 refresh guard (CONTRACT.md §6.1 rule 11, C-12 N4.5)',
            );
        }

        self::assertCount(
            2,
            $history,
            'no POST /api/v1/auth/refresh for an adopted client-credentials token (CONTRACT.md §6.1 rule 11, C-12 N4.5)',
        );
    }

    /** @param array<string,mixed> $claims */
    private static function jwtWithClaims(array $claims): string
    {
        $segment = static fn (array $data): string => rtrim(
            strtr(base64_encode((string) json_encode($data)), '+/', '-_'),
            '=',
        );

        return $segment(['alg' => 'none', 'typ' => 'JWT']) . '.' . $segment($claims) . '.signature';
    }

    public function testAdoptedCredentialIsNeverSentToOauth2Endpoints(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'access_token' => 'adopted-access', 'token_type' => 'Bearer', 'expires_in' => 3600,
            ])),
            new Response(200, [], (string) json_encode(['active' => false])),
        ], history: $history);

        $client->loginClientCredentials(configuration: $this->configuration(), adoptAsCredential: true);
        $client->introspect('some-token', configuration: $this->configuration());

        $introspectRequest = $history[1]['request'];
        self::assertSame('', $introspectRequest->getHeaderLine('Authorization'), 'CONTRACT.md §12.1 note 3: never send a bearer credential to /oauth2/*');
    }

    // ===================================================================================
    // introspect
    // ===================================================================================

    public function testIntrospectHappyPathReturnsTypedResult(): void
    {
        $history = [];
        $client = $this->client([
            new Response(200, [], (string) json_encode([
                'active' => true, 'sub' => 'user-1', 'client_id' => 'my-app', 'scope' => 'openid profile',
                'token_type' => 'Bearer', 'exp' => 4102444800, 'iat' => 1751500000,
            ])),
        ], history: $history);

        $result = $client->introspect('a-token', configuration: $this->configuration());

        self::assertInstanceOf(IntrospectionResult::class, $result);
        self::assertTrue($result->active);
        self::assertSame('user-1', $result->sub);
        self::assertSame('my-app', $result->clientId);

        $body = (string) $history[0]['request']->getBody();
        parse_str($body, $form);
        self::assertSame('a-token', $form['token']);
        self::assertSame(self::CLIENT_ID, $form['client_id']);
        self::assertSame(self::CLIENT_SECRET, $form['client_secret']);
        self::assertSame('POST', $history[0]['request']->getMethod());
        self::assertSame(self::TENANT_UUID, self::queryParam($history[0]['request']->getUri()->getQuery(), 'tenant_id'));
    }

    public function testIntrospectWithTokenTypeHint(): void
    {
        $history = [];
        $client = $this->client([new Response(200, [], (string) json_encode(['active' => true]))], history: $history);

        $client->introspect('a-token', tokenTypeHint: 'access_token', configuration: $this->configuration());

        parse_str((string) $history[0]['request']->getBody(), $form);
        self::assertSame('access_token', $form['token_type_hint']);
    }

    public function testIntrospectNonJsonResponseRaisesNetworkError(): void
    {
        $client = $this->client([new Response(200, [], 'not json')]);

        $this->expectException(\Axiam\Sdk\Core\NetworkError::class);
        $client->introspect('a-token', configuration: $this->configuration());
    }

    public function testIntrospectWithoutClientSecretRaisesAuthError(): void
    {
        $client = $this->client([], withSecret: false);

        $this->expectException(AuthError::class);
        $client->introspect('a-token', configuration: $this->configuration());
    }

    public function testIntrospectInactiveTokenReturnsActiveFalse(): void
    {
        $client = $this->client([new Response(200, [], (string) json_encode(['active' => false]))]);

        $result = $client->introspect('unknown-token', configuration: $this->configuration());

        self::assertFalse($result->active);
        self::assertNull($result->sub);
    }

    /**
     * §12.3 rule 3: 401 from /oauth2/introspect -> OAuthProtocolError, NEVER the §9
     * refresh guard.
     *
     * This is the regression test for the structural invariant named at the OIDC
     * transport seam in {@see AxiamClient} (conformance-review F-14): the rule holds
     * only because no 401→refresh interceptor sits on the transport §12 uses, and
     * nothing in the type system notices if one is added later. So the wire log is
     * asserted directly — zero `/api/v1/auth/refresh` calls — rather than left to be
     * inferred from a MockHandler "queue is empty" error.
     */
    public function test401FromIntrospectSurfacesAsOAuthProtocolErrorAndNeverEntersRefreshGuard(): void
    {
        // Only ONE response queued. If the SDK mistakenly triggered the §9 refresh
        // guard (POST /api/v1/auth/refresh) on this 401, MockHandler would throw
        // "queue is empty" on that unexpected second request instead of surfacing
        // OAuthProtocolError from the first.
        $history = [];
        $client = $this->client([
            new Response(401, [], (string) json_encode([
                'error' => 'invalid_client', 'error_description' => 'client authentication failed',
            ])),
        ], history: $history);

        try {
            $client->introspect('a-token', configuration: $this->configuration());
            self::fail('expected OAuthProtocolError');
        } catch (OAuthProtocolError $e) {
            self::assertSame('invalid_client: client authentication failed', $e->getMessage());
        }

        self::assertSame(0, self::refreshCalls($history), self::NO_REFRESH_MESSAGE);
    }

    // ===================================================================================
    // revoke
    // ===================================================================================

    public function testRevokeIdempotentOnUnknownToken(): void
    {
        // RFC 7009: the server answers 200 for an unknown/expired/already-revoked
        // token too -- revoke() must not raise anything for this.
        $client = $this->client([new Response(200)]);

        $client->revoke('a-token-the-server-has-never-seen', configuration: $this->configuration());
        self::assertTrue(true, 'revoke() of an unknown token must not throw');
    }

    public function testRevokeSendsFormEncodedBodyWithTenantIdQuery(): void
    {
        $history = [];
        $client = $this->client([new Response(200)], history: $history);

        $client->revoke('a-token', tokenTypeHint: 'refresh_token', configuration: $this->configuration());

        $request = $history[0]['request'];
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        self::assertSame(self::TENANT_UUID, self::queryParam($request->getUri()->getQuery(), 'tenant_id'));
        parse_str((string) $request->getBody(), $form);
        self::assertSame('a-token', $form['token']);
        self::assertSame('refresh_token', $form['token_type_hint']);
    }

    /**
     * §12.3 rule 3: 401 from /oauth2/revoke -> OAuthProtocolError, NEVER the §9 refresh
     * guard. The introspect twin above explains why the wire log is asserted directly
     * (conformance-review F-14).
     */
    public function test401FromRevokeSurfacesAsOAuthProtocolErrorAndNeverEntersRefreshGuard(): void
    {
        $history = [];
        $client = $this->client([
            new Response(401, [], (string) json_encode([
                'error' => 'invalid_client', 'error_description' => 'bad credentials',
            ])),
        ], history: $history);

        try {
            $client->revoke('a-token', configuration: $this->configuration());
            self::fail('expected OAuthProtocolError');
        } catch (OAuthProtocolError $e) {
            self::assertSame('invalid_client: bad credentials', $e->getMessage());
        }

        self::assertSame(0, self::refreshCalls($history), self::NO_REFRESH_MESSAGE);
    }

    /**
     * How many `/api/v1/auth/refresh` (§9 / §1 cookie-session refresh) calls the
     * transaction log contains — see the F-14 note on the introspect test above.
     *
     * @param array<int,array{request: \Psr\Http\Message\RequestInterface}> $history
     */
    private static function refreshCalls(array $history): int
    {
        return \count(array_filter(
            $history,
            static fn (array $transaction): bool => $transaction['request']->getUri()->getPath() === '/api/v1/auth/refresh',
        ));
    }

    public function test5xxFromRevokeIsNetworkErrorNotSuccess(): void
    {
        $client = $this->client([new Response(500, [], 'boom')]);

        $this->expectException(\Axiam\Sdk\Core\NetworkError::class);
        $client->revoke('a-token', configuration: $this->configuration());
    }

    /** §12.1 rule 4: a public client revokes with `client_id` alone. */
    public function testRevokeWithoutAClientSecretSendsTheClientIdAlone(): void
    {
        $history = [];
        $client = $this->client([new Response(200)], withSecret: false, history: $history);

        $client->revoke('a-token', configuration: $this->configuration());

        self::assertCount(1, $history);
        parse_str((string) $history[0]['request']->getBody(), $form);
        self::assertSame(['token' => 'a-token', 'client_id' => self::CLIENT_ID], $form);
    }

    // ===================================================================================
    // contract 1.42 — discovery advertises the tenant inside the endpoint URLs
    // ===================================================================================

    /**
     * As of contract 1.42 the server appends `?tenant_id=<uuid>` to the token, revocation,
     * introspection, device-authorization, PAR and end-session URLs it advertises in
     * discovery, whenever the discovery request named a tenant or the deployment sets
     * `oauth2_default_tenant_id`. (`userinfo_endpoint` and `jwks_uri` are deliberately
     * never scoped.)
     *
     * An SDK that APPENDS its own `tenant_id` therefore now puts `?tenant_id=A&tenant_id=B`
     * on the wire. This one replaces instead of appending — `OidcClient::withQuery()` merges
     * over the endpoint's existing query — so exactly one survives, and the resolved value
     * wins: it is the tenant the caller or session actually authenticated against, and a
     * silent mismatch between the two is worse than a deterministic one.
     *
     * Unrelated parameters on the advertised endpoint are preserved: RFC 6749 §3.1/§3.2
     * require a client to retain the endpoint's own query component. So are the port, path
     * and fragment.
     */
    public function testAnAdvertisedTenantIdOnTheTokenEndpointIsReplacedNotDoubled(): void
    {
        $advertised = '99999999-9999-9999-9999-999999999999';
        $history = [];
        $client = $this->client([new Response(200, [], (string) json_encode([
            'access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 900,
        ]))], history: $history);

        $client->loginClientCredentials(configuration: $this->configurationWithTokenEndpoint(
            self::BASE_URL . '/oauth2/token?tenant_id=' . $advertised . '&audience=legacy',
        ));

        $uri = $history[0]['request']->getUri();
        $query = $uri->getQuery();
        self::assertSame(1, substr_count($query, 'tenant_id='), 'exactly one tenant_id: ' . $query);
        self::assertSame(self::TENANT_UUID, self::queryParam($query, 'tenant_id'));
        self::assertSame('legacy', self::queryParam($query, 'audience'));
        self::assertSame('/oauth2/token', $uri->getPath());
    }

    /** The same on the revocation endpoint, which discovery scopes for the same reason. */
    public function testAnAdvertisedTenantIdOnTheRevocationEndpointIsReplacedNotDoubled(): void
    {
        $history = [];
        $client = $this->client([new Response(200)], history: $history);

        $client->revoke('a-token', configuration: $this->configurationWithRevocationEndpoint(
            self::BASE_URL . ':8443/oauth2/revoke?tenant_id=99999999-9999-9999-9999-999999999999',
        ));

        $uri = $history[0]['request']->getUri();
        self::assertSame(1, substr_count($uri->getQuery(), 'tenant_id='));
        self::assertSame(self::TENANT_UUID, self::queryParam($uri->getQuery(), 'tenant_id'));
        self::assertSame(8443, $uri->getPort());
        self::assertSame('/oauth2/revoke', $uri->getPath());
    }

    private function configurationWithTokenEndpoint(string $tokenEndpoint): OidcConfiguration
    {
        $base = $this->configuration();

        return new OidcConfiguration(
            issuer: $base->issuer,
            authorization_endpoint: $base->authorization_endpoint,
            token_endpoint: $tokenEndpoint,
            userinfo_endpoint: $base->userinfo_endpoint,
            jwks_uri: $base->jwks_uri,
            revocation_endpoint: $base->revocation_endpoint,
            introspection_endpoint: $base->introspection_endpoint,
            response_types_supported: $base->response_types_supported,
            subject_types_supported: $base->subject_types_supported,
            id_token_signing_alg_values_supported: $base->id_token_signing_alg_values_supported,
            scopes_supported: $base->scopes_supported,
            token_endpoint_auth_methods_supported: $base->token_endpoint_auth_methods_supported,
            claims_supported: $base->claims_supported,
            grant_types_supported: $base->grant_types_supported,
        );
    }

    private function configurationWithRevocationEndpoint(string $revocationEndpoint): OidcConfiguration
    {
        $base = $this->configuration();

        return new OidcConfiguration(
            issuer: $base->issuer,
            authorization_endpoint: $base->authorization_endpoint,
            token_endpoint: $base->token_endpoint,
            userinfo_endpoint: $base->userinfo_endpoint,
            jwks_uri: $base->jwks_uri,
            revocation_endpoint: $revocationEndpoint,
            introspection_endpoint: $base->introspection_endpoint,
            response_types_supported: $base->response_types_supported,
            subject_types_supported: $base->subject_types_supported,
            id_token_signing_alg_values_supported: $base->id_token_signing_alg_values_supported,
            scopes_supported: $base->scopes_supported,
            token_endpoint_auth_methods_supported: $base->token_endpoint_auth_methods_supported,
            claims_supported: $base->claims_supported,
            grant_types_supported: $base->grant_types_supported,
        );
    }

    private static function queryParam(string $query, string $name): ?string
    {
        parse_str($query, $parsed);

        return is_string($parsed[$name] ?? null) ? $parsed[$name] : null;
    }
}
