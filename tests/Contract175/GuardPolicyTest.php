<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\Attributes\RequireAccess;
use Axiam\Sdk\Attributes\RequireRole;
use Axiam\Sdk\Attributes\RequireScope;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Auth\PresentedProofs;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Laravel\AxiamGate;
use Axiam\Sdk\Laravel\AxiamMiddleware;
use Axiam\Sdk\Management\ValidationError;
use Axiam\Sdk\Symfony\AxiamAuthSubscriber;
use Axiam\Sdk\Symfony\AxiamVoter;
use Axiam\Sdk\Tests\Fixtures\AccessTokenFixtureTrait;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response as HttpResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;

/**
 * Contract 1.75: §10.1 "Rule 6 at start-up" (a guard states its audience), §10.1 rule 14 (a UMA
 * permission token is not a sign-in) and §11.2 rule 12 (what the helpers do with one).
 */
final class GuardPolicyTest extends TestCase
{
    use AccessTokenFixtureTrait;

    private const TENANT = 'acme-tenant';
    private const RESOURCE = '11111111-1111-4111-8111-11111111aaaa';
    private const OTHER = '22222222-2222-4222-8222-222222222222';

    /** @var list<RequestInterface> */
    private array $requests = [];

    /**
     * @param array<string,mixed> $options extra named arguments of the client
     * @param list<Response> $then responses after discovery and the JWKS
     */
    private function client(array $options = [], array $then = []): AxiamClient
    {
        $jwks = (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json');
        $mock = new MockHandler([
            new Response(200, [], '{"jwks_uri":"/oauth2/jwks"}'),
            new Response(200, [], $jwks),
            ...$then,
        ]);
        $this->requests = [];
        $record = Middleware::tap(function (RequestInterface $r): void {
            $this->requests[] = $r;
        });
        $stack = HandlerStack::create($mock);
        $stack->push($record);

        return new AxiamClient('https://api.test', self::TENANT, ...$options, transportHandler: $stack);
    }

    /** @param array<string,mixed> $claims */
    private function token(array $claims = [], array $header = []): string
    {
        return $this->mintAccessToken($claims + ['aud' => 'axiam:user'], $header);
    }

    /** @return iterable<string, array{array<string,mixed>}> */
    public static function unstatedAudiences(): iterable
    {
        yield 'nothing' => [[]];
        yield 'blank' => [['expectedAudience' => ' ']];
        yield 'empty string' => [['expectedAudience' => '']];
        yield 'empty list' => [['expectedAudience' => []]];
        yield 'list with a blank' => [['expectedAudience' => ['']]];
        yield 'list with one blank member' => [['expectedAudience' => ['axiam:user', '']]];
        yield 'audience and opt-out' => [['expectedAudience' => 'axiam:user', 'acceptAnyTenantAudience' => true]];
    }

    /**
     * @dataProvider unstatedAudiences
     *
     * @param array<string,mixed> $options
     */
    public function testEveryGuardRefusesToStart(array $options): void
    {
        $client = $this->client($options);
        foreach ([
            static fn () => new AxiamMiddleware($client, self::TENANT),
            static fn () => new AxiamAuthSubscriber($client, self::TENANT),
        ] as $start) {
            try {
                $start();
                self::fail('the guard started');
            } catch (ValidationError $e) {
                self::assertStringContainsString('expectedAudience', $e->getMessage());
                self::assertStringContainsString('acceptAnyTenantAudience', $e->getMessage());
                self::assertStringStartsWith('AXIAM guard configuration error', $e->getMessage());
            }
        }
    }

    /**
     * @dataProvider unstatedAudiences
     *
     * @param array<string,mixed> $options
     */
    public function testEveryPublicVerifyFunctionRefusesTheCall(array $options): void
    {
        $client = $this->client($options);
        $token = $this->token();
        $calls = [
            static fn () => $client->verifyLocally($token, self::TENANT),
            static fn () => $client->verifyWithProofs($token, self::TENANT, PresentedProofs::none()),
            static fn () => $client->verifyLocallyOrFallback($token, self::TENANT),
        ];
        foreach ($calls as $call) {
            try {
                $call();
                self::fail('the call was answered');
            } catch (ValidationError) {
                self::assertSame([], $this->requests, 'refused before the token is read');
            }
        }
    }

    public function testEitherOfTwoAudiencesIsAdmittedAndAThirdIsNot(): void
    {
        $client = $this->client(['expectedAudience' => ['axiam:user', 'https://api.example']]);

        self::assertNotNull($client->verifyLocally($this->token(), self::TENANT));
        self::assertNotNull($client->verifyLocally($this->token(['aud' => ['x', 'https://api.example']]), self::TENANT));
        self::assertNull($client->verifyLocally($this->token(['aud' => 'axiam:m2m']), self::TENANT));
    }

    public function testTheOptOutRelaxesOnlyTheAudience(): void
    {
        $client = $this->client(['acceptAnyTenantAudience' => true]);

        self::assertNotNull($client->verifyLocally($this->token(['aud' => 'anything']), self::TENANT));
        self::assertNull($client->verifyLocally($this->token(['tenant_id' => 'other']), self::TENANT));
        self::assertNull($client->verifyLocally($this->token(['exp' => time() - 3600]), self::TENANT));
        self::assertNull($client->verifyLocally($this->token([], ['typ' => 'JWT']), self::TENANT));
    }

    public function testAClientWithoutAGuardNeedsNoAudience(): void
    {
        self::assertInstanceOf(AxiamClient::class, $this->client());
    }

    public function testTheIdTokenPathDoesNotAskForAnAudience(): void
    {
        $jwks = (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json');
        $verifier = new JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([
                new Response(200, [], '{}'),
                new Response(200, [], $jwks),
            ]))]),
            'https://api.test',
        );

        self::assertArrayHasKey('sub', $verifier->verifyIdTokenSignature($this->token()));
    }

    // -- rule 14 -------------------------------------------------------------

    private static function entry(int $exp = 4102444800): array
    {
        return ['resource_id' => self::RESOURCE, 'resource_scopes' => ['read'], 'exp' => $exp];
    }

    /** @return iterable<string, array{mixed, bool}> claim value, well-formed */
    public static function permissionClaims(): iterable
    {
        yield 'one entry' => [[self::entry()], true];
        yield 'empty' => [[], true];
        yield 'null' => [null, false];
        yield 'a string' => ['all', false];
        yield 'a malformed entry' => [[self::entry(), ['resource_id' => 'nope']], false];
        yield 'an object' => [new \stdClass(), false];
        yield 'a non-string scope' => [[['resource_id' => self::RESOURCE, 'resource_scopes' => [1], 'exp' => 1]], false];
        yield 'a textual exp' => [[['resource_id' => self::RESOURCE, 'resource_scopes' => [], 'exp' => '1']], false];
    }

    /** @return array{int, array<string,mixed>|null} status and identity, through both bridges */
    private function guard(AxiamClient $client, string $token): array
    {
        $request = Request::create('/documents', 'GET', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]);
        $laravel = (new AxiamMiddleware($client, self::TENANT))
            ->handle($request, static fn () => new HttpResponse('ok'));

        $symfonyRequest = clone $request;
        $symfonyRequest->attributes->remove('axiam_user');
        $kernel = $this->createStub(HttpKernelInterface::class);
        $event = new RequestEvent($kernel, $symfonyRequest, HttpKernelInterface::MAIN_REQUEST);
        (new AxiamAuthSubscriber($client, self::TENANT))->onKernelRequest($event);

        self::assertSame($laravel->getStatusCode(), $event->getResponse()?->getStatusCode() ?? 200);
        self::assertSame($request->attributes->get('axiam_user'), $symfonyRequest->attributes->get('axiam_user'));

        return [$laravel->getStatusCode(), $request->attributes->get('axiam_user')];
    }

    /** @dataProvider permissionClaims */
    public function testAPermissionTokenIsRefusedByDefault(mixed $claim): void
    {
        $token = $this->token(['permissions' => $claim]);

        foreach ([['expectedAudience' => 'axiam:user'], ['acceptAnyTenantAudience' => true]] as $options) {
            self::assertSame(401, $this->guard($this->client($options), $token)[0]);
        }
    }

    /** @dataProvider permissionClaims */
    public function testTheOptInAdmitsAWellFormedPermissionToken(mixed $claim, bool $wellFormed): void
    {
        $client = $this->client(['expectedAudience' => 'axiam:user', 'acceptPermissionTokens' => true]);

        [$status, $identity] = $this->guard($client, $this->token(['permissions' => $claim]));

        self::assertSame($wellFormed ? 200 : 401, $status);
        if ($wellFormed) {
            self::assertSame($claim, $identity['permissions'] ?? null);
        }
    }

    public function testTheOptInKeepsTheAudienceAndLeavesOrdinaryTokensAlone(): void
    {
        $client = $this->client(['expectedAudience' => 'axiam:user', 'acceptPermissionTokens' => true]);

        self::assertSame(401, $this->guard($client, $this->token(['permissions' => [], 'aud' => 'x']))[0]);
        [$status, $identity] = $this->guard($client, $this->token());
        self::assertSame(200, $status);
        self::assertArrayNotHasKey('permissions', (array) $identity);
    }

    public function testAnExpiredPermissionIsNotPartOfTheIdentity(): void
    {
        $client = $this->client(['expectedAudience' => 'axiam:user', 'acceptPermissionTokens' => true]);

        [, $identity] = $this->guard($client, $this->token(['permissions' => [self::entry(1)]]));

        self::assertSame([], $identity['permissions'] ?? null);
    }

    // -- §11.2 rule 12 -------------------------------------------------------

    /** @param list<array<string,mixed>> $permissions */
    private static function rpt(array $permissions): array
    {
        return [
            'user_id' => 'u', 'tenant_id' => self::TENANT,
            'roles' => ['admin'], 'scopes' => ['admin'], 'permissions' => $permissions,
        ];
    }

    private static function decision(bool $allowed): Response
    {
        return new Response(200, ['Content-Type' => 'application/json'], (string) json_encode(['allowed' => $allowed]));
    }

    public function testRequireAuthAcceptsAndRoleAndScopeRefuseAPermissionToken(): void
    {
        $enforcer = new AccessEnforcer($this->client());

        self::assertNull($enforcer->enforceAuth(self::rpt([])));
        self::assertSame(403, $enforcer->enforceRole(self::rpt([]), new RequireRole('admin'))?->getStatusCode());
        self::assertSame(403, $enforcer->enforceScope(self::rpt([]), new RequireScope('admin'))?->getStatusCode());
    }

    public function testRequireAccessFollowsTheServerWithinTheListedPermissions(): void
    {
        foreach ([true, false] as $allowed) {
            $mock = new MockHandler([self::decision($allowed)]);
            $sent = [];
            $stack = HandlerStack::create($mock);
            $stack->push(Middleware::tap(static function (RequestInterface $r) use (&$sent): void {
                $sent[] = $r;
            }));
            $enforcer = new AccessEnforcer(new AxiamClient('https://api.test', self::TENANT, transportHandler: $stack));

            $response = $enforcer->enforceAccess(
                self::rpt([self::entry()]),
                new RequireAccess('read', resourceId: strtoupper(self::RESOURCE)),
            );

            self::assertSame($allowed ? null : 403, $response?->getStatusCode());
            self::assertCount(1, $sent);
        }
    }

    public function testRequireAccessOutsideThePermissionsMakesNoCall(): void
    {
        $enforcer = new AccessEnforcer(new AxiamClient('https://api.test', self::TENANT, transportHandler: new MockHandler([])));
        $cases = [
            'another action' => [[self::entry()], 'write', self::RESOURCE],
            'another resource' => [[self::entry()], 'read', self::OTHER],
            'an expired entry' => [[self::entry(1)], 'read', self::RESOURCE],
            'no entry' => [[], 'read', self::RESOURCE],
        ];
        foreach ($cases as $name => [$permissions, $action, $resource]) {
            $response = $enforcer->enforceAccess(self::rpt($permissions), new RequireAccess($action, resourceId: $resource));
            self::assertSame(403, $response?->getStatusCode(), $name);
            self::assertStringContainsString('authorization_denied', (string) $response?->getContent(), $name);
        }
    }

    public function testTheGateAndTheVoterStayWithinThePermissions(): void
    {
        $sent = [];
        $stack = HandlerStack::create(new MockHandler([self::decision(true), self::decision(true)]));
        $stack->push(Middleware::tap(static function (RequestInterface $r) use (&$sent): void {
            $sent[] = $r;
        }));
        $client = new AxiamClient('https://api.test', self::TENANT, transportHandler: $stack, acceptPermissionTokens: true);
        $identity = self::rpt([self::entry()]);
        $gate = new AxiamGate($client, static fn (): array => $identity);
        $requests = new RequestStack();
        $request = Request::create('/');
        $request->attributes->set('axiam_user', $identity);
        $requests->push($request);
        $voter = new AxiamVoter($client, $requests);

        self::assertFalse($gate->allows(self::OTHER, 'read'));
        self::assertSame(-1, $voter->vote(new NullToken(), null, [self::OTHER . ':read']));
        self::assertSame([], $sent);
        self::assertTrue($gate->allows(self::RESOURCE, 'read'));
        self::assertSame(1, $voter->vote(new NullToken(), null, [self::RESOURCE . ':read']));
        self::assertCount(2, $sent);
        self::assertSame('u', json_decode((string) $sent[0]->getBody(), true)['subject_id'] ?? null);
    }

    public function testAnOptedInGateOrVoterMustSeeTheIdentity(): void
    {
        $client = new AxiamClient('https://api.test', self::TENANT, acceptPermissionTokens: true);

        foreach ([static fn () => new AxiamGate($client), static fn () => new AxiamVoter($client)] as $start) {
            try {
                $start();
                self::fail('constructed');
            } catch (ValidationError $e) {
                self::assertStringContainsString('acceptPermissionTokens', $e->getMessage());
            }
        }
    }
}
