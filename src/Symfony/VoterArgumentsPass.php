<?php

declare(strict_types=1);

namespace Axiam\Sdk\Symfony;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

// Guarded like AxiamBundle, which adds this pass.
if (interface_exists(CompilerPassInterface::class)) {
    /**
     * Gives each declared {@see AxiamVoter} the `request_stack`, and `security.token_storage`
     * when the application has one, where the application states no argument of its own.
     *
     * @internal Added by {@see AxiamBundle}.
     */
    final class VoterArgumentsPass implements CompilerPassInterface
    {
        /** Sets `$requests` and `$tokens` on every declared voter that states none. */
        public function process(ContainerBuilder $container): void
        {
            foreach ($container->getDefinitions() as $definition) {
                if ($this->classOf($definition, $container) !== AxiamVoter::class) {
                    continue;
                }
                $this->supply($container, $definition, 1, '$requests', RequestStack::class, 'request_stack');
                $this->supply($container, $definition, 2, '$tokens', TokenStorageInterface::class, 'security.token_storage');
            }
        }

        /** The definition's class. It may still be a `%parameter%` when this pass runs. */
        private function classOf(Definition $definition, ContainerBuilder $container): ?string
        {
            $class = $definition->getClass();
            $parameter = trim((string) $class, '%');
            if ($class === "%{$parameter}%" && $container->hasParameter($parameter)) {
                $class = $container->getParameter($parameter);
            }

            return is_string($class) ? $class : null;
        }

        /**
         * Sets the argument `$name` to `$service`, unless the service is absent or the
         * definition already states the argument: by position, name, type, or type and name.
         */
        private function supply(
            ContainerBuilder $container,
            Definition $definition,
            int $position,
            string $name,
            string $type,
            string $service,
        ): void {
            $arguments = $definition->getArguments();
            foreach ([$position, $name, $type, "{$type} {$name}"] as $key) {
                if (array_key_exists($key, $arguments)) {
                    return;
                }
            }
            if ($container->has($service)) {
                $definition->setArgument($name, new Reference($service));
            }
        }
    }
}
