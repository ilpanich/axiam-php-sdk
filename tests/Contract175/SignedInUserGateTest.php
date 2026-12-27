<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\Attributes\RequireAccess;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Laravel\AxiamGate;
use Axiam\Sdk\Management\ValidationError;
use Axiam\Sdk\Symfony\AxiamBundle;
use Axiam\Sdk\Symfony\AxiamVoter;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;

/**
 * The Gate and the voter authorize the request's signed-in user. The server here allows
 * everything to the application's own account and to `alice`, nothing to anyone else.
 */
final class SignedInUserGateTest extends TestCase
{
    private const RESOURCE = '55555555-5555-4555-8555-555555555555';

    /** @var list<string|null> the `subject_id` of each check sent */
    private array $subjects = [];

    private function client(): AxiamClient
    {
        return new AxiamClient('https://api.test', 'acme', transportHandler: function (RequestInterface $request) {
            $subject = json_decode((string) $request->getBody(), true)['subject_id'] ?? null;
            $this->subjects[] = $subject;
            $allowed = $subject === null || $subject === 'alice' || $subject === 'service-account';

            return Create::promiseFor(new Response(200, [], (string) json_encode(['allowed' => $allowed])));
        });
    }

    /** @return array{bool, bool} what the Gate and the voter answer for a request carrying `$identity` */
    private function decide(mixed $identity): array
    {
        $client = $this->client();
        $gate = new AxiamGate($client, static fn (): mixed => $identity);

        $request = Request::create('/');
        if ($identity !== null) {
            $request->attributes->set('axiam_user', $identity);
        }
        $requests = new RequestStack();
        $requests->push($request);
        $vote = (new AxiamVoter($client, $requests))->vote(new NullToken(), null, [self::RESOURCE . ':read']);

        return [$gate->allows(self::RESOURCE, 'read'), $vote === 1];
    }

    public function testAUserWithoutThePermissionIsRefusedThoughTheApplicationHasIt(): void
    {
        self::assertSame([false, false], $this->decide(['user_id' => 'bob', 'tenant_id' => 't']));
        self::assertSame(['bob', 'bob'], $this->subjects);
    }

    public function testAUserOrServiceAccountWithThePermissionIsAllowedAsItself(): void
    {
        self::assertSame([true, true], $this->decide(['user_id' => 'alice', 'tenant_id' => 't']));
        self::assertSame([true, true], $this->decide(['user_id' => 'service-account', 'tenant_id' => 't']));
        self::assertSame(['alice', 'alice', 'service-account', 'service-account'], $this->subjects);
    }

    /** @return iterable<string, array{mixed}> */
    public static function noIdentity(): iterable
    {
        yield 'none' => [null];
        yield 'a string' => ['alice'];
        yield 'no user id' => [['tenant_id' => 't']];
        yield 'an empty user id' => [['user_id' => '', 'tenant_id' => 't']];
        yield 'a numeric user id' => [['user_id' => 7, 'tenant_id' => 't']];
    }

    /** @dataProvider noIdentity */
    public function testWithoutAUserIdNothingIsAllowedOrSent(mixed $identity): void
    {
        self::assertSame([false, false], $this->decide($identity));
        self::assertSame([], $this->subjects);
    }

    public function testAGateOrVoterWithoutAnIdentitySourceIsNotBuilt(): void
    {
        $client = $this->client();
        foreach ([static fn () => new AxiamGate($client), static fn () => new AxiamVoter($client)] as $build) {
            try {
                $build();
                self::fail('constructed');
            } catch (ValidationError $e) {
                self::assertStringContainsString('signed-in user', $e->getMessage());
            }
        }
    }

    /** `require_access` must not fall back to the application's own account either. */
    public function testTheEnforcerRefusesAnIdentityWithoutAUserId(): void
    {
        $enforcer = new AccessEnforcer($this->client());
        $attribute = new RequireAccess(action: 'read', resourceParam: 'id');

        foreach ([['tenant_id' => 't'], ['user_id' => '', 'tenant_id' => 't']] as $identity) {
            $refusal = $enforcer->enforceAccess($identity, $attribute, ['id' => self::RESOURCE]);
            self::assertSame(401, $refusal?->getStatusCode());
        }
        self::assertSame([], $this->subjects);
    }

    public function testTheBundleGivesADeclaredVoterTheRequestStack(): void
    {
        $container = new ContainerBuilder();
        $container->register('request_stack', RequestStack::class);
        $container->register(AxiamClient::class, AxiamClient::class)->setArguments(['https://api.test', 'acme']);
        $container->register(AxiamVoter::class, AxiamVoter::class)
            ->setArgument('$client', new \Symfony\Component\DependencyInjection\Reference(AxiamClient::class))
            ->setPublic(true);

        (new AxiamBundle())->build($container);
        $container->compile();

        self::assertInstanceOf(AxiamVoter::class, $container->get(AxiamVoter::class));
    }

    public function testTheBundleGivesADeclaredVoterTheTokenStorageWhenThereIsOne(): void
    {
        $container = new ContainerBuilder();
        $container->register('request_stack', RequestStack::class);
        $container->register('security.token_storage', \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage::class);
        $voter = $container->register(AxiamVoter::class, AxiamVoter::class);

        $this->runBundlePasses($container);

        self::assertSame('security.token_storage', (string) $voter->getArgument('$tokens'));
    }

    public function testTheBundleFindsAVoterWhoseClassIsAParameter(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('app.voter.class', AxiamVoter::class);
        $container->register('request_stack', RequestStack::class);
        $voter = $container->register('app.voter', '%app.voter.class%');

        $this->runBundlePasses($container);

        self::assertSame('request_stack', (string) $voter->getArgument('$requests'));
    }

    /** An argument the application states is its own, however it is keyed and even when null. */
    public function testTheBundleKeepsAnArgumentTheApplicationStates(): void
    {
        $storage = \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface::class;
        $mine = new \Symfony\Component\DependencyInjection\Reference('app.token_storage');
        foreach ([['$tokens' => null], [2 => $mine], [$storage => $mine], [$storage . ' $tokens' => $mine]] as $stated) {
            $container = new ContainerBuilder();
            $container->register('security.token_storage', \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage::class);
            $voter = $container->register(AxiamVoter::class, AxiamVoter::class)->setArguments($stated);

            $this->runBundlePasses($container);

            self::assertSame($stated, $voter->getArguments());
        }
    }

    /** Runs the passes the bundle adds, and no other. */
    private function runBundlePasses(ContainerBuilder $container): void
    {
        $passes = $container->getCompilerPassConfig();
        $before = $passes->getBeforeOptimizationPasses();
        (new AxiamBundle())->build($container);
        foreach ($passes->getBeforeOptimizationPasses() as $pass) {
            if (!in_array($pass, $before, true)) {
                $pass->process($container);
            }
        }
    }
}
