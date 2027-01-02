<?php

declare(strict_types=1);

namespace Axiam\Sdk\Symfony;

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\Attributes\AttributeResolver;
use Axiam\Sdk\Attributes\RequireAccess;
use Axiam\Sdk\Attributes\RequireAuth;
use Axiam\Sdk\Attributes\RequireRole;
use Axiam\Sdk\Attributes\RequireScope;

// D-01: the entire class definition is wrapped in an `interface_exists` guard, exactly
// like {@see AxiamAuthSubscriber} — this file never fatals if `symfony/event-dispatcher`/
// `symfony/http-kernel` happen to be absent, and PSR-4's lazy autoloading never even
// `require`s this file for a non-Symfony consumer.
if (interface_exists(\Symfony\Component\EventDispatcher\EventSubscriberInterface::class)) {
    /**
     * Symfony CONTRACT.md §11 declarative-authorization enforcement listener: an
     * `EventSubscriberInterface` on `KernelEvents::CONTROLLER` — the SAME extension
     * point Symfony's own `#[IsGranted]` attribute is enforced from
     * (`Symfony\Component\Security\Http\EventListener\IsGrantedAttributeListener`).
     * Once the framework has resolved the controller callable for the matched route,
     * this listener reflects that callable for `#[RequireAuth]`/`#[RequireAccess]`/
     * `#[RequireRole]` (see {@see AttributeResolver}: method-level attributes take precedence over class-level ones,
     * mirroring the same override rule as annotation-based enforcement in every other
     * AXIAM SDK that ships this feature) and, when any are present, delegates the
     * actual decision to {@see AccessEnforcer} — this class contains NO authorization
     * logic of its own, only reflection + wiring.
     *
     * Identity comes from the `axiam_user` request attribute — the same one
     * {@see AxiamAuthSubscriber} populates on `kernel.request` (which runs strictly
     * BEFORE `kernel.controller`, so the identity is always already resolved by the
     * time this listener runs). A missing attribute (guard not installed, or the
     * request never authenticated) is treated as "no identity", which
     * {@see AccessEnforcer} maps to 401 — this listener never attempts its own token
     * extraction or verification (CONTRACT.md §11.2.1).
     *
     * Short-circuiting on `kernel.controller`: `ControllerEvent` (unlike
     * `RequestEvent`) has no `setResponse()` — the idiomatic way to abort at this stage
     * (the same technique Symfony's own `IsGrantedAttributeListener` effectively
     * achieves via the exception listener) is to REPLACE the resolved controller with
     * a zero-argument closure that simply returns the precomputed error response;
     * `kernel.view`/the HTTP kernel then invokes that closure instead of the original
     * controller, and its return value becomes the final response unchanged.
     *
     * MUST be manually registered (Pitfall 5, same as {@see AxiamAuthSubscriber} and
     * {@see AxiamVoter}): tag this class `kernel.event_subscriber` in the consuming
     * app's own `config/services.yaml` — see `examples/symfony_app/services.yaml`.
     */
    final class AxiamAccessAttributeListener implements \Symfony\Component\EventDispatcher\EventSubscriberInterface
    {
        public function __construct(private readonly AccessEnforcer $enforcer)
        {
        }

        /** @return array<string,string> */
        public static function getSubscribedEvents(): array
        {
            return [\Symfony\Component\HttpKernel\KernelEvents::CONTROLLER => 'onKernelController'];
        }

        /**
         * Reflects the resolved controller for `#[RequireAuth]`/`#[RequireRole]`/
         * `#[RequireAccess]` and, when any are present, enforces them via
         * {@see AccessEnforcer} — replacing the controller with a closure returning the
         * error response on the first failing check. Checks are evaluated in the order
         * auth -> role -> scope -> access (each of {@see AccessEnforcer}'s own methods re-checks
         * authentication internally too, so this ordering only affects which message a
         * caller sees first, never the correctness of the final decision).
         *
         * @param \Symfony\Component\HttpKernel\Event\ControllerEvent $event The
         *        kernel's controller-resolution event; its controller is replaced with
         *        an error-returning closure on a failing check.
         */
        public function onKernelController(\Symfony\Component\HttpKernel\Event\ControllerEvent $event): void
        {
            try {
                $reflected = $this->reflectController($event->getController());
            } catch (\ReflectionException) {
                // FAIL CLOSED (§11.2 rule 14): what cannot be read may declare a guard.
                $event->setController(static fn (): \Symfony\Component\HttpFoundation\JsonResponse
                    => new \Symfony\Component\HttpFoundation\JsonResponse([
                        'error' => 'authorization_denied',
                        'message' => 'the controller cannot be inspected for authorization attributes',
                    ], 403));

                return;
            }
            if ($reflected === null) {
                return;
            }
            [$method, $class] = $reflected;

            $requireAuth = AttributeResolver::findAttribute($method, $class, RequireAuth::class);
            $requireRole = AttributeResolver::findAttribute($method, $class, RequireRole::class);
            $requireScopes = AttributeResolver::findAttributes($method, $class, RequireScope::class);
            $requireAccess = AttributeResolver::findAttribute($method, $class, RequireAccess::class);

            if ($requireAuth === null && $requireRole === null && $requireScopes === [] && $requireAccess === null) {
                return;
            }

            $request = $event->getRequest();
            $rawIdentity = $request->attributes->get('axiam_user');
            /** @var array{user_id: string, tenant_id: string, roles?: list<string>|null, scopes?: list<string>|null}|null $identity */
            $identity = is_array($rawIdentity) ? $rawIdentity : null;

            $response = null;
            if ($requireAuth !== null) {
                $response = $this->enforcer->enforceAuth($identity);
            }
            if ($response === null && $requireRole !== null) {
                $response = $this->enforcer->enforceRole($identity, $requireRole);
            }
            // `#[RequireScope]` is repeatable and the instances are ANDed: every one must pass.
            foreach ($requireScopes as $requireScope) {
                if ($response !== null) {
                    break;
                }
                $response = $this->enforcer->enforceScope($identity, $requireScope);
            }
            if ($response === null && $requireAccess !== null) {
                $response = $this->enforcer->enforceAccess($identity, $requireAccess, $request->attributes->all());
            }

            if ($response !== null) {
                $event->setController(static fn (): \Symfony\Component\HttpFoundation\JsonResponse => $response);
            }
        }

        /**
         * Resolves the reflection pair `[ReflectionMethod, ReflectionClass]` for a
         * Symfony controller callable, or `null` when the callable has no declarations at all
         * (an anonymous function or a plain function, on which PHP forbids
         * `Attribute::TARGET_METHOD`/`TARGET_CLASS` attributes).
         *
         * Supports every controller shape Symfony itself resolves: `[$controllerInstance,
         * 'methodName']`, the string form `'App\Controller\Foo::bar'`, an invokable
         * controller service/object (`__invoke`), and a method passed as a closure.
         *
         * @return array{0: \ReflectionMethod, 1: \ReflectionClass<object>}|null
         *
         * @throws \ReflectionException when the controller names a method that cannot be read.
         */
        private function reflectController(mixed $controller): ?array
        {
            if ($controller instanceof \Closure) {
                $function = new \ReflectionFunction($controller);
                $class = $function->getClosureCalledClass() ?? $function->getClosureScopeClass();
                if ($class === null || str_contains($function->getName(), '{closure')) {
                    return null;
                }

                return [$class->getMethod($function->getName()), $class];
            }
            if (is_array($controller) && count($controller) === 2) {
                [$objectOrClass, $methodName] = $controller;
                $className = is_object($objectOrClass) ? $objectOrClass::class : (string) $objectOrClass;
            } elseif (is_string($controller) && str_contains($controller, '::')) {
                [$className, $methodName] = explode('::', $controller, 2);
            } elseif (is_object($controller) && method_exists($controller, '__invoke')) {
                $className = $controller::class;
                $methodName = '__invoke';
            } else {
                return null;
            }

            if (!class_exists($className)) {
                throw new \ReflectionException('the controller class does not exist');
            }

            return [new \ReflectionMethod($className, $methodName), new \ReflectionClass($className)];
        }
    }
}
