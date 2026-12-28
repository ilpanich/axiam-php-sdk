<?php

declare(strict_types=1);

namespace Axiam\Sdk\Laravel;

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Oidc\MemoryOidcStateStore;
use Axiam\Sdk\Oidc\OidcLoginFlow;
use Axiam\Sdk\Oidc\OidcStateStoreInterface;

// D-01: the entire class definition is wrapped in a `class_exists` guard so that
// autoloading this file (which only ever happens because a real Laravel application
// listed it under `extra.laravel.providers` and Laravel's own package-discovery
// mechanism referenced it by name) never fatals if `illuminate/support` happens to be
// absent for any reason — a non-Laravel consumer of `axiam/axiam-sdk` never triggers
// Laravel's discovery mechanism at all, so this file is never even `require`d in that
// case (PSR-4 autoloading is lazy), but the guard is added as defense-in-depth per this
// plan's own `must_haves` (never assume the class is unreachable by name alone).
if (class_exists(\Illuminate\Support\ServiceProvider::class)) {
    /**
     * Auto-discovered Laravel bridge entry point (D-01): listed under `composer.json`
     * `extra.laravel.providers`, so a Laravel consumer gets this provider registered
     * with ZERO manual wiring beyond `composer require axiam/axiam-sdk` (true
     * zero-config auto-discovery, unlike the Symfony bridge which has no equivalent
     * mechanism without a published Flex recipe).
     *
     * `register()` binds a singleton {@see AxiamClient} configured from
     * `config('axiam.*')` (falling back to `AXIAM_*` environment variables so a
     * consumer never needs to publish a config file to get started). `boot()`
     * registers the `axiam.auth` middleware alias ({@see AxiamMiddleware}) and the
     * `axiam` Gate ability ({@see AxiamGate}, D-02) — `can:axiam,id,'read'`
     * route middleware then works out of the box — plus the `axiam.access` middleware
     * alias ({@see AxiamAccessMiddleware}, backed by {@see AccessEnforcer}, CONTRACT.md
     * §11) for the declarative `#[RequireAuth]`/`#[RequireAccess]`/`#[RequireRole]`
     * helpers.
     */
    final class AxiamServiceProvider extends \Illuminate\Support\ServiceProvider
    {
        public function register(): void
        {
            $this->app->singleton(AxiamClient::class, static function ($app): AxiamClient {
                $config = $app->bound('config') ? $app->make('config') : null;

                $baseUrl = $config !== null
                    ? (string) $config->get('axiam.base_url', getenv('AXIAM_BASE_URL') ?: '')
                    : (string) (getenv('AXIAM_BASE_URL') ?: '');
                $tenant = $config !== null
                    ? (string) $config->get('axiam.tenant', getenv('AXIAM_TENANT') ?: '')
                    : (string) (getenv('AXIAM_TENANT') ?: '');
                $customCa = $config !== null
                    ? $config->get('axiam.custom_ca', getenv('AXIAM_CUSTOM_CA') ?: null)
                    : (getenv('AXIAM_CUSTOM_CA') ?: null);

                // CONTRACT.md §12 (optional, off by default — a §1–§11-only consumer
                // never sets these env vars/config keys and every §12 call is simply
                // unreachable from routes it never registers).
                $oidcClientId = $config !== null
                    ? $config->get('axiam.oidc.client_id', getenv('AXIAM_OIDC_CLIENT_ID') ?: null)
                    : (getenv('AXIAM_OIDC_CLIENT_ID') ?: null);
                $oidcClientSecret = $config !== null
                    ? $config->get('axiam.oidc.client_secret', getenv('AXIAM_OIDC_CLIENT_SECRET') ?: null)
                    : (getenv('AXIAM_OIDC_CLIENT_SECRET') ?: null);
                $oidcTenantId = $config !== null
                    ? $config->get('axiam.oidc.tenant_id', getenv('AXIAM_OIDC_TENANT_ID') ?: null)
                    : (getenv('AXIAM_OIDC_TENANT_ID') ?: null);

                // CONTRACT.md §10.1 rules 5/6. The issuer check is off unless stated. The
                // audience has no default, and the guard refuses to be built unless
                // `expected_audience` (a string or a list) or `accept_any_tenant_audience`
                // is set.
                $expectedIssuer = $config !== null
                    ? $config->get('axiam.expected_issuer', getenv('AXIAM_EXPECTED_ISSUER') ?: null)
                    : (getenv('AXIAM_EXPECTED_ISSUER') ?: null);
                $expectedAudience = $config !== null
                    ? $config->get('axiam.expected_audience', getenv('AXIAM_EXPECTED_AUDIENCE') ?: null)
                    : (getenv('AXIAM_EXPECTED_AUDIENCE') ?: null);
                $flag = static fn (string $key, string $env): bool => filter_var(
                    $config !== null ? $config->get($key, getenv($env) ?: false) : (getenv($env) ?: false),
                    FILTER_VALIDATE_BOOLEAN,
                );

                return new AxiamClient(
                    baseUrl: $baseUrl,
                    tenant: $tenant,
                    customCa: is_string($customCa) && $customCa !== '' ? $customCa : null,
                    oidcClientId: is_string($oidcClientId) && $oidcClientId !== '' ? $oidcClientId : null,
                    oidcClientSecret: is_string($oidcClientSecret) && $oidcClientSecret !== '' ? $oidcClientSecret : null,
                    oidcTenantId: is_string($oidcTenantId) && $oidcTenantId !== '' ? $oidcTenantId : null,
                    expectedIssuer: is_string($expectedIssuer) && $expectedIssuer !== '' ? $expectedIssuer : null,
                    expectedAudience: is_string($expectedAudience) || is_array($expectedAudience) ? $expectedAudience : null,
                    acceptAnyTenantAudience: $flag('axiam.accept_any_tenant_audience', 'AXIAM_ACCEPT_ANY_TENANT_AUDIENCE'),
                    acceptPermissionTokens: $flag('axiam.accept_permission_tokens', 'AXIAM_ACCEPT_PERMISSION_TOKENS'),
                );
            });

            $this->app->singleton(AxiamMiddleware::class, function ($app): AxiamMiddleware {
                $config = $app->bound('config') ? $app->make('config') : null;
                $tenant = $config !== null
                    ? (string) $config->get('axiam.tenant', getenv('AXIAM_TENANT') ?: '')
                    : (string) (getenv('AXIAM_TENANT') ?: '');
                $resourceMetadataUrl = self::resourceMetadataUrl($app);

                return new AxiamMiddleware($app->make(AxiamClient::class), $tenant, $resourceMetadataUrl);
            });

            $this->app->singleton(AxiamGate::class, static fn ($app): AxiamGate => new AxiamGate(
                $app->make(AxiamClient::class),
                static fn (): mixed => $app->bound('request') ? $app->make('request')->attributes->get('axiam_user') : null,
            ));

            // CONTRACT.md §11: one shared AccessEnforcer, reused by both the
            // axiam.access middleware here and (independently) the Symfony bridge.
            $this->app->singleton(AccessEnforcer::class, static fn ($app): AccessEnforcer => new AccessEnforcer(
                $app->make(AxiamClient::class),
                resourceMetadataUrl: self::resourceMetadataUrl($app),
            ));

            $this->app->singleton(AxiamAccessMiddleware::class, static fn ($app): AxiamAccessMiddleware => new AxiamAccessMiddleware(
                $app->make(AccessEnforcer::class),
            ));

            // CONTRACT.md §12 (plan T8 item 2, optional/off-by-default): a default
            // in-memory state store — an application that needs a shared (multi-instance)
            // store overrides this binding with its own OidcStateStoreInterface
            // implementation, exactly like any other Laravel container binding.
            $this->app->singleton(OidcStateStoreInterface::class, static fn (): MemoryOidcStateStore => new MemoryOidcStateStore());

            $this->app->singleton(OidcLoginFlow::class, static function ($app): OidcLoginFlow {
                $config = $app->bound('config') ? $app->make('config') : null;
                $redirectUri = $config !== null
                    ? (string) $config->get('axiam.oidc.redirect_uri', getenv('AXIAM_OIDC_REDIRECT_URI') ?: '')
                    : (string) (getenv('AXIAM_OIDC_REDIRECT_URI') ?: '');
                $scope = $config !== null
                    ? $config->get('axiam.oidc.scope', getenv('AXIAM_OIDC_SCOPE') ?: null)
                    : (getenv('AXIAM_OIDC_SCOPE') ?: null);

                return new OidcLoginFlow(
                    client: $app->make(AxiamClient::class),
                    store: $app->make(OidcStateStoreInterface::class),
                    redirectUri: $redirectUri,
                    scope: is_string($scope) && $scope !== '' ? $scope : null,
                );
            });

            $this->app->singleton(OidcLoginController::class, static fn ($app): OidcLoginController => new OidcLoginController(
                $app->make(OidcLoginFlow::class),
            ));
            $this->app->singleton(OidcCallbackController::class, static fn ($app): OidcCallbackController => new OidcCallbackController(
                $app->make(OidcLoginFlow::class),
            ));
        }

        /**
         * CONTRACT.md §28.5's opt-in option, read from `axiam.mcp.resource_metadata_url`
         * (falling back to `AXIAM_MCP_RESOURCE_METADATA_URL`, matching every other
         * config/env pair this provider reads) — shared by the {@see AxiamMiddleware}
         * and {@see AccessEnforcer} singleton factories so the two agree without an
         * application having to configure it twice. `null` when unset, which is §28's
         * off-by-default state.
         */
        private static function resourceMetadataUrl(mixed $app): ?string
        {
            $config = $app->bound('config') ? $app->make('config') : null;
            $value = $config !== null
                ? $config->get('axiam.mcp.resource_metadata_url', getenv('AXIAM_MCP_RESOURCE_METADATA_URL') ?: null)
                : (getenv('AXIAM_MCP_RESOURCE_METADATA_URL') ?: null);

            return is_string($value) && $value !== '' ? $value : null;
        }

        /**
         * Registers the `axiam.auth` route-middleware alias so applications can guard routes with
         * `->middleware('axiam.auth')` (D-02, §10) instead of referencing the middleware class.
         */
        public function boot(): void
        {
            // Route middleware alias — `->middleware('axiam.auth')` (D-02, §10).
            if ($this->app->bound('router')) {
                $this->app->make('router')->aliasMiddleware('axiam.auth', AxiamMiddleware::class);

                // CONTRACT.md §11: ->middleware('axiam.access:ACTION,SCOPE,RESOURCE_PARAM')
                // (SCOPE and RESOURCE_PARAM optional) or, with no params,
                // attribute-reflection off the resolved controller (see
                // AxiamAccessMiddleware's own docblock for both styles).
                $this->app->make('router')->aliasMiddleware('axiam.access', AxiamAccessMiddleware::class);
            }

            // CONTRACT.md §12 (plan T8 item 2): a route MACRO, not an auto-registered
            // route — calling Route::axiamOidcLogin() is what an application does to
            // opt IN to the "Login with AXIAM" flow; nothing here registers a route on
            // its own, so a §1–§11-only consumer is completely unaffected.
            if (class_exists(\Illuminate\Support\Facades\Route::class)) {
                // Deliberately calls the Route FACADE (not `$this->get(...)`) so this
                // closure needs no `illuminate/routing`-typed `$this` binding — this
                // package declares no runtime dependency on `illuminate/routing` at all
                // (D-01), only on `illuminate/support`/`illuminate/contracts`.
                \Illuminate\Support\Facades\Route::macro(
                    'axiamOidcLogin',
                    function (string $loginPath = '/auth/axiam/login', string $callbackPath = '/auth/axiam/callback'): void {
                        \Illuminate\Support\Facades\Route::get($loginPath, OidcLoginController::class);
                        \Illuminate\Support\Facades\Route::get($callbackPath, OidcCallbackController::class);
                    },
                );
            }

            // CONTRACT.md §28.3: a route MACRO — calling
            // Route::serveProtectedResourceMetadata($metadata) is what an application
            // does to opt IN to publishing the RFC 9728 document; nothing here
            // registers a route on its own, so a §1–§27-only consumer is completely
            // unaffected. `$guard`, when given, is cross-checked against `$metadata`
            // per §28.5 rule 3 before the route is registered; omit it when the guard
            // runs in a separate process, where nothing can be cross-checked.
            if (class_exists(\Illuminate\Support\Facades\Route::class)) {
                \Illuminate\Support\Facades\Route::macro(
                    'serveProtectedResourceMetadata',
                    function (
                        \Axiam\Sdk\Mcp\ProtectedResourceMetadata $metadata,
                        ?AxiamMiddleware $guard = null,
                    ): void {
                        if ($guard !== null) {
                            $guardOptions = $guard->mcpGuardOptions();
                            if ($guardOptions !== null) {
                                \Axiam\Sdk\Mcp\Mcp::checkGuardAgreement($metadata, $guardOptions, $guard->client()->expectedAudiences());
                            }
                        }

                        // §28.3 rule 4: identical for every caller — the closure below
                        // builds the SAME response, from the SAME immutable $metadata,
                        // on every request; nothing here varies per caller.
                        \Illuminate\Support\Facades\Route::get(
                            $metadata->metadataPath,
                            static fn () => \Axiam\Sdk\Mcp\Mcp::toJsonResponse($metadata),
                        );
                    },
                );
            }

            // The `axiam` Gate ability — `can:axiam,id,'read'` route middleware
            // (D-02), decided for the request's signed-in user by {@see AxiamGate}.
            // `?object $user`: axiam.auth signs no Laravel user in, and Laravel skips an
            // ability whose first parameter refuses a guest.
            if (class_exists(\Illuminate\Support\Facades\Gate::class)) {
                \Illuminate\Support\Facades\Gate::define(
                    'axiam',
                    function (?object $user, ?string $resource = null, ?string $action = null): bool {
                        if ($resource === null || $action === null) {
                            return false;
                        }
                        $gate = $this->app->make(AxiamGate::class);
                        // The Gate's own default user: a different `$user` was named by the
                        // caller (`Gate::forUser`, `$bob->can`), and is not answered for.
                        $signedIn = $this->app->bound('auth')
                            ? ($this->app->make('auth')->userResolver())()
                            : null;

                        return $gate->isRequestUser($user, $signedIn) && $gate->allows($resource, $action);
                    },
                );
            }
        }
    }
}
