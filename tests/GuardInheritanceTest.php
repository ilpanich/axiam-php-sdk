<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\Attributes\RequireAccess;
use Axiam\Sdk\Attributes\RequireAuth;
use Axiam\Sdk\Attributes\RequireRole;
use Axiam\Sdk\Attributes\RequireScope;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Laravel\AxiamAccessMiddleware;
use Axiam\Sdk\Symfony\AxiamAccessAttributeListener;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

#[RequireAuth]
abstract class GuardedByAuthBase
{
}
#[RequireRole('admin')]
abstract class GuardedByRoleBase
{
}
#[RequireScope('documents:read')]
abstract class GuardedByScopeBase
{
}
#[RequireAccess(action: 'read', resourceId: '22222222-2222-2222-2222-222222222222')]
abstract class GuardedByAccessBase
{
}
#[RequireAuth]
interface GuardedByAuth
{
}
#[RequireRole('admin')]
interface GuardedByRole
{
}
#[RequireScope('documents:read')]
interface GuardedByScope
{
}
#[RequireAccess(action: 'read', resourceId: '22222222-2222-2222-2222-222222222222')]
interface GuardedByAccess
{
}
#[RequireRole('admin')]
trait GuardedByRoleTrait
{
}
abstract class MiddleOfRoleChain extends GuardedByRoleBase
{
}
interface ExtendsGuardedByRole extends GuardedByRole
{
}

final class AuthFromBaseController extends GuardedByAuthBase
{
    public function act(): string
    {
        return 'ok';
    }
}
final class RoleFromGrandparentController extends MiddleOfRoleChain
{
    public function act(): string
    {
        return 'ok';
    }
}
final class ScopeFromBaseController extends GuardedByScopeBase
{
    public function act(): string
    {
        return 'ok';
    }
}
final class AccessFromBaseController extends GuardedByAccessBase
{
    public function act(): string
    {
        return 'ok';
    }
}
final class AuthFromInterfaceController implements GuardedByAuth
{
    public function act(): string
    {
        return 'ok';
    }
}
final class RoleFromInterfaceController implements ExtendsGuardedByRole
{
    public function act(): string
    {
        return 'ok';
    }
}
final class ScopeFromInterfaceController implements GuardedByScope
{
    public function act(): string
    {
        return 'ok';
    }
}
final class AccessFromInterfaceController implements GuardedByAccess
{
    public function act(): string
    {
        return 'ok';
    }
}
final class RoleFromTraitController
{
    use GuardedByRoleTrait;

    public function act(): string
    {
        return 'ok';
    }
}

abstract class GuardedMethodBase
{
    #[RequireRole('admin')]
    public function act(): string
    {
        return 'ok';
    }
}
#[RequireRole('viewer')]
final class OverridingController extends GuardedMethodBase
{
    public function act(): string
    {
        return 'overridden';
    }
}
interface GuardedMethod
{
    #[RequireRole('admin')]
    public function act(): string;
}
final class ImplementingController implements GuardedMethod
{
    public function act(): string
    {
        return 'ok';
    }
}

final class GuardRouteStub
{
    public function __construct(private readonly string $action)
    {
    }

    public function getActionName(): string
    {
        return $this->action;
    }

    /** @return array<string,mixed> */
    public function parameters(): array
    {
        return [];
    }
}

final class GuardRequestStub extends Request
{
    public ?GuardRouteStub $stub = null;

    public function route(): ?GuardRouteStub
    {
        return $this->stub;
    }
}

/**
 * CONTRACT.md §11.2 rule 14 (contract 1.77): a guard declared on a type holds for every
 * handler of that type and of its sub-types, and a handler that cannot be read is refused.
 */
final class GuardInheritanceTest extends TestCase
{
    private const IDENTITY = [
        'user_id' => '11111111-1111-1111-1111-111111111111',
        'tenant_id' => 'acme',
        'roles' => ['viewer'],
        'scopes' => [],
    ];

    /** @return iterable<string,array{class-string,?array<string,mixed>,int}> */
    public static function inheritedGuards(): iterable
    {
        yield 'auth, base class' => [AuthFromBaseController::class, null, 401];
        yield 'auth, interface' => [AuthFromInterfaceController::class, null, 401];
        yield 'role, grandparent' => [RoleFromGrandparentController::class, self::IDENTITY, 403];
        yield 'role, parent interface' => [RoleFromInterfaceController::class, self::IDENTITY, 403];
        yield 'role, trait' => [RoleFromTraitController::class, self::IDENTITY, 403];
        yield 'scope, base class' => [ScopeFromBaseController::class, self::IDENTITY, 403];
        yield 'scope, interface' => [ScopeFromInterfaceController::class, self::IDENTITY, 403];
        yield 'access, base class' => [AccessFromBaseController::class, self::IDENTITY, 403];
        yield 'access, interface' => [AccessFromInterfaceController::class, self::IDENTITY, 403];
        // The overridden method's guard is nearer than the sub-class's own.
        yield 'role, overridden method' => [OverridingController::class, self::IDENTITY, 403];
        yield 'role, interface method' => [ImplementingController::class, self::IDENTITY, 403];
    }

    private static function enforcer(): AccessEnforcer
    {
        $client = new AxiamClient(
            'https://api.test',
            'acme',
            transportHandler: new MockHandler([new Response(200, [], '{"allowed":false}')]),
        );

        return new AccessEnforcer($client);
    }

    /**
     * @param class-string             $controller
     * @param array<string,mixed>|null $identity
     *
     * @dataProvider inheritedGuards
     */
    public function testSymfonyListener(string $controller, ?array $identity, int $status): void
    {
        self::assertSame($status, self::symfonyStatus([new $controller(), 'act'], $identity));
    }

    /**
     * @param class-string             $controller
     * @param array<string,mixed>|null $identity
     *
     * @dataProvider inheritedGuards
     */
    public function testLaravelMiddleware(string $controller, ?array $identity, int $status): void
    {
        $request = GuardRequestStub::create('/');
        self::assertInstanceOf(GuardRequestStub::class, $request);
        $request->stub = new GuardRouteStub($controller . '@act');
        $request->attributes->set('axiam_user', $identity);

        $response = (new AxiamAccessMiddleware(self::enforcer()))->handle($request, static fn (): string => 'ran');

        self::assertInstanceOf(\Symfony\Component\HttpFoundation\Response::class, $response);
        self::assertSame($status, $response->getStatusCode());
    }

    public function testAControllerMethodPassedAsAClosureKeepsItsGuards(): void
    {
        $closure = \Closure::fromCallable([new RoleFromGrandparentController(), 'act']);

        self::assertSame(403, self::symfonyStatus($closure, self::IDENTITY));
    }

    public function testAControllerThatCannotBeReflectedIsRefused(): void
    {
        $magic = new class {
            /** @param list<mixed> $arguments */
            public function __call(string $name, array $arguments): string
            {
                return 'ran';
            }
        };

        self::assertSame(403, self::symfonyStatus([$magic, 'act'], self::IDENTITY));
    }

    public function testAnAnonymousClosureDeclaresNothingAndRuns(): void
    {
        self::assertSame(200, self::symfonyStatus(static fn (): string => 'ran', null));
    }

    /** @param array<string,mixed>|null $identity */
    private static function symfonyStatus(callable $controller, ?array $identity): int
    {
        $request = Request::create('/');
        $request->attributes->set('axiam_user', $identity);
        $kernel = new class implements HttpKernelInterface {
            public function handle(
                Request $request,
                int $type = self::MAIN_REQUEST,
                bool $catch = true,
            ): \Symfony\Component\HttpFoundation\Response {
                return new \Symfony\Component\HttpFoundation\Response();
            }
        };
        $event = new ControllerEvent($kernel, $controller, $request, HttpKernelInterface::MAIN_REQUEST);

        (new AxiamAccessAttributeListener(self::enforcer()))->onKernelController($event);
        $result = ($event->getController())();

        return $result instanceof \Symfony\Component\HttpFoundation\Response ? $result->getStatusCode() : 200;
    }
}
