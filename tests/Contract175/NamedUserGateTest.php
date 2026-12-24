<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Laravel\AxiamGate;
use Axiam\Sdk\Laravel\AxiamServiceProvider;
use Axiam\Sdk\Symfony\AxiamVoter;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * A gate or voter asked about ANOTHER named user refuses without a call (§11.2 rule 13); asked
 * about the request's own user, under whatever name the application has for them, it answers.
 */
final class NamedUserGateTest extends TestCase
{
    private const RESOURCE = '55555555-5555-4555-8555-555555555555';
    private const ALICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private int $calls = 0;

    protected function tearDown(): void
    {
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication(null);
    }

    private function client(): AxiamClient
    {
        return new AxiamClient('https://api.test', 'acme', transportHandler: function (RequestInterface $request) {
            ++$this->calls;

            return Create::promiseFor(new Response(200, [], '{"allowed":true}'));
        });
    }

    /** A Laravel user model: the identifier is the application's own, not AXIAM's. */
    private static function laravelUser(int|string $id): Authenticatable
    {
        return new class($id) implements Authenticatable {
            public function __construct(private readonly int|string $id)
            {
            }

            public function getAuthIdentifierName(): string
            {
                return 'id';
            }

            public function getAuthIdentifier(): mixed
            {
                return $this->id;
            }

            public function getAuthPasswordName(): string
            {
                return 'password';
            }

            public function getAuthPassword(): string
            {
                return '';
            }

            public function getRememberToken(): string
            {
                return '';
            }

            public function setRememberToken($value): void
            {
            }

            public function getRememberTokenName(): string
            {
                return '';
            }
        };
    }

    /**
     * The provider's `axiam` ability, for an application whose own signed-in user is
     * `$signedIn` and whose request carries the AXIAM identity of Alice.
     */
    private function ability(?object $signedIn): \Closure
    {
        $request = Request::create('/');
        $request->attributes->set('axiam_user', ['user_id' => self::ALICE, 'tenant_id' => 't']);
        $auth = new class($signedIn) {
            public function __construct(private readonly ?object $user)
            {
            }

            public function userResolver(): \Closure
            {
                return fn (): ?object => $this->user;
            }
        };
        $gate = new class {
            public ?\Closure $ability = null;

            public function define(string $name, \Closure $callback): void
            {
                $this->ability = $callback;
            }

            public function macro(string $name, \Closure $macro): void
            {
            }

            public function aliasMiddleware(string $alias, string $class): void
            {
            }
        };
        $gateService = new AxiamGate($this->client(), static fn (): mixed => $request->attributes->get('axiam_user'));
        $app = new class(['gate' => $gate, \Illuminate\Contracts\Auth\Access\Gate::class => $gate, 'router' => $gate, 'auth' => $auth, 'request' => $request, AxiamGate::class => $gateService]) implements \ArrayAccess {
            /** @param array<string,object> $services */
            public function __construct(private readonly array $services)
            {
            }

            public function bound(string $name): bool
            {
                return isset($this->services[$name]);
            }

            public function make(string $name): object
            {
                return $this->services[$name];
            }

            public function offsetExists(mixed $offset): bool
            {
                return isset($this->services[$offset]);
            }

            public function offsetGet(mixed $offset): mixed
            {
                return $this->services[$offset];
            }

            public function offsetSet(mixed $offset, mixed $value): void
            {
            }

            public function offsetUnset(mixed $offset): void
            {
            }
        };
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($app);
        (new AxiamServiceProvider($app))->boot();
        self::assertNotNull($gate->ability);

        return $gate->ability;
    }

    public function testLaravelGateRefusesAnotherNamedUser(): void
    {
        $me = self::laravelUser(7);
        $ability = $this->ability($me);

        // Gate::forUser($bob)->allows(...) and $bob->can(...) hand the ability $bob.
        self::assertFalse($ability(self::laravelUser(8), self::RESOURCE, 'read'));
        // A different kind of user with the same number is someone else.
        self::assertFalse($ability((object) ['id' => 7], self::RESOURCE, 'read'));
        self::assertSame(0, $this->calls);

        // The request's own user: the same object, a second copy of it, or no Laravel user.
        self::assertTrue($ability($me, self::RESOURCE, 'read'));
        self::assertTrue($ability(self::laravelUser(7), self::RESOURCE, 'read'));
        self::assertTrue($ability(null, self::RESOURCE, 'read'));
        self::assertSame(3, $this->calls);
    }

    public function testLaravelGateWithoutALaravelLoginAnswersOnlyForTheAxiamUsersOwnId(): void
    {
        $ability = $this->ability(null);

        self::assertFalse($ability(self::laravelUser(8), self::RESOURCE, 'read'));
        self::assertSame(0, $this->calls);
        self::assertTrue($ability(self::laravelUser(self::ALICE), self::RESOURCE, 'read'));
        self::assertTrue($ability(null, self::RESOURCE, 'read'));
    }

    public function testSymfonyVoterRefusesAnotherNamedUser(): void
    {
        $request = Request::create('/');
        $request->attributes->set('axiam_user', ['user_id' => self::ALICE, 'tenant_id' => 't']);
        $requests = new RequestStack();
        $requests->push($request);
        $me = new InMemoryUser('me@example.com', null);
        $bob = new InMemoryUser('bob@example.com', null);
        $storage = new TokenStorage();
        $voter = new AxiamVoter($this->client(), $requests, $storage);
        $checker = new AuthorizationChecker($storage, new AccessDecisionManager([$voter]));
        $attribute = self::RESOURCE . ':read';

        // No Symfony login.
        self::assertFalse($checker->isGrantedForUser($bob, $attribute));
        self::assertSame(0, $this->calls);
        self::assertTrue($checker->isGranted($attribute));
        self::assertTrue($checker->isGrantedForUser(new InMemoryUser(self::ALICE, null), $attribute));

        // The application's own Symfony login.
        $storage->setToken(new UsernamePasswordToken($me, 'main'));
        $calls = $this->calls;
        self::assertFalse($checker->isGrantedForUser($bob, $attribute));
        self::assertSame(-1, $voter->vote(new UsernamePasswordToken($bob, 'main'), null, [$attribute]));
        self::assertSame($calls, $this->calls);
        self::assertTrue($checker->isGranted($attribute));
        self::assertTrue($checker->isGrantedForUser($me, $attribute));
        self::assertTrue($checker->isGrantedForUser(new InMemoryUser('me@example.com', null), $attribute));
    }

    public function testSymfonyVoterWithoutTheTokenStorageRefusesAUserItCannotPlace(): void
    {
        $request = Request::create('/');
        $request->attributes->set('axiam_user', ['user_id' => self::ALICE, 'tenant_id' => 't']);
        $requests = new RequestStack();
        $requests->push($request);
        $voter = new AxiamVoter($this->client(), $requests);
        $attribute = self::RESOURCE . ':read';

        $bob = new UsernamePasswordToken(new InMemoryUser('bob@example.com', null), 'main');
        self::assertSame(-1, $voter->vote($bob, null, [$attribute]));
        self::assertSame(0, $this->calls);
        self::assertSame(1, $voter->vote(new NullToken(), null, [$attribute]));
    }

    /** A worker that serves request after request from one container must not remember a user. */
    public function testOneGateAndVoterServeTwoSuccessiveRequests(): void
    {
        $subjects = [];
        $client = new AxiamClient('https://api.test', 'acme', transportHandler: function (RequestInterface $request) use (&$subjects) {
            $subjects[] = json_decode((string) $request->getBody(), true)['subject_id'] ?? null;

            return Create::promiseFor(new Response(200, [], '{"allowed":true}'));
        });
        $current = null;
        $gate = new AxiamGate($client, static function () use (&$current): mixed {
            return $current?->attributes->get('axiam_user');
        });
        $requests = new RequestStack();
        $voter = new AxiamVoter($client, $requests, new TokenStorage());

        foreach (['alice', 'bob', null] as $user) {
            $current = Request::create('/');
            if ($user !== null) {
                $current->attributes->set('axiam_user', ['user_id' => $user, 'tenant_id' => 't']);
            }
            $requests->push($current);
            self::assertSame($user !== null, $gate->allows(self::RESOURCE, 'read'));
            self::assertSame($user !== null ? 1 : -1, $voter->vote(new NullToken(), null, [self::RESOURCE . ':read']));
            $requests->pop();
        }

        self::assertSame(['alice', 'alice', 'bob', 'bob'], $subjects);
    }
}
