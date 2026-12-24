<?php

declare(strict_types=1);

namespace Axiam\Sdk\Symfony;

// D-01: guarded exactly like the Laravel `AxiamServiceProvider`'s `class_exists` wrapper
// (defense-in-depth) — PSR-4 autoloading is already lazy, so this file is only ever
// `require`d when a real Symfony application's own `config/bundles.php` explicitly
// references `Axiam\Sdk\Symfony\AxiamBundle::class` by name. Unlike Laravel's
// `extra.laravel.providers` auto-discovery, Symfony has NO equivalent zero-config
// mechanism for a plain `composer require` without a published Flex recipe (out of
// scope this phase, Pitfall 5) — this bundle MUST be manually listed in
// `config/bundles.php`, and `AxiamAuthSubscriber`/`AxiamVoter` MUST be manually tagged in
// the consuming app's own `config/services.yaml` (see `examples/symfony_app/`).
if (class_exists(\Symfony\Component\HttpKernel\Bundle\Bundle::class)) {
    /**
     * The Symfony bundle bootstrap. It has no container extension: the services are declared in
     * the application's own `config/services.yaml` (Pitfall 5). The one thing it does is give a
     * declared {@see AxiamVoter} the `request_stack`, where the voter reads the signed-in user,
     * and `security.token_storage` when the application has SecurityBundle.
     */
    final class AxiamBundle extends \Symfony\Component\HttpKernel\Bundle\Bundle
    {
        public function build(\Symfony\Component\DependencyInjection\ContainerBuilder $container): void
        {
            $container->addCompilerPass(new class implements \Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface {
                /** Sets `$requests` and `$tokens` on every declared voter that states none. */
                public function process(\Symfony\Component\DependencyInjection\ContainerBuilder $container): void
                {
                    foreach ($container->getDefinitions() as $definition) {
                        $arguments = $definition->getArguments();
                        if ($definition->getClass() !== AxiamVoter::class) {
                            continue;
                        }
                        foreach ([1 => ['$requests', 'request_stack'], 2 => ['$tokens', 'security.token_storage']] as $position => [$name, $service]) {
                            if ($container->has($service) && !isset($arguments[$name]) && !isset($arguments[$position])) {
                                $definition->setArgument($name, new \Symfony\Component\DependencyInjection\Reference($service));
                            }
                        }
                    }
                }
            });
        }
    }
}
