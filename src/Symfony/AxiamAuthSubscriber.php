<?php

declare(strict_types=1);

namespace Axiam\Sdk\Symfony;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Mcp\McpGuardOptions;

// D-01: the entire class definition is wrapped in an `interface_exists` guard (mirrors
// the Laravel `AxiamServiceProvider`'s `class_exists` wrapper, defense-in-depth) so this
// file never fatals if `symfony/event-dispatcher`/`symfony/http-kernel` happen to be
// absent — a non-Symfony consumer of `axiam/axiam-sdk` never references this class by
// name, so PSR-4's lazy autoloading never even `require`s this file in that case.
if (interface_exists(\Symfony\Component\EventDispatcher\EventSubscriberInterface::class)) {
    /**
     * Symfony authentication subscriber (D-02, CONTRACT.md §10): listens to
     * `kernel.request`, extracts the bearer/cookie token, verifies it via
     * {@see AxiamClient::verifyLocally()} — the no-fallback seam mandated by §10.1 rule 8
     * — and populates the `axiam_user` request attribute with `user_id`/`tenant_id`/`roles`/`scopes`
     * on success (`roles` from the token's `roles` claim only, `null` when it has none; `scopes` from `scope`). Short-circuits the request with a standardized 401 JSON error body on any
     * failure (missing token, invalid signature, expired token). Never duplicates
     * JWKS-verify logic itself (D-02 prohibition) — every security-critical decision is
     * made by {@see AxiamClient}.
     *
     * The decision is always about the CALLER's credential. This subscriber deliberately
     * does not use {@see AxiamClient::verifyLocallyOrFallback()}: its reactive-refresh
     * fallback verifies *this application's own* session, so a request whose token fails
     * verification would be admitted under the app's own principal (SEC-085).
     *
     * MUST be manually registered (Pitfall 5): Symfony has no Laravel-style zero-config
     * auto-discovery for a plain `composer require` without a published Flex recipe (out
     * of scope this phase). A consuming app must tag this class
     * `kernel.event_subscriber` in its own `config/services.yaml` in addition to listing
     * {@see AxiamBundle} in `config/bundles.php` — see `examples/symfony_app/`.
     *
     * CSRF (cookie double-submit, CONTRACT.md §3): when the credential was sourced from
     * the `axiam_access` COOKIE (not the `Authorization` header) and the request method
     * is state-changing (anything other than GET/HEAD/OPTIONS), this subscriber
     * additionally requires the `X-CSRF-Token` request header to be present and equal
     * (constant-time) to the `axiam_csrf` cookie value, short-circuiting with 403 on
     * mismatch/absence. Bearer-header requests are CSRF-immune by construction — a
     * cross-site attacker cannot set arbitrary request headers — but a cookie
     * automatically attached by the browser is not, and in any same-site deployment
     * where `axiam_access` reaches this app, the non-httpOnly `axiam_csrf` cookie does
     * too. This mirrors, locally, the same double-submit check the AXIAM server performs
     * on its own endpoints (§3).
     *
     * It listens twice. At priority {@see self::IDENTIFY_PRIORITY}, above the security
     * firewall (8), it only records the signed-in user, so `access_control` rules and the voter
     * see it; it answers nothing there, and the application's own login, logout and entry
     * points are untouched. At priority 0, after the firewall, it refuses.
     *
     * MCP resource-server helpers (CONTRACT.md §28, opt-in): supplying `$resourceMetadataUrl`
     * turns on the RFC 6750 `WWW-Authenticate` challenge on every 401 this subscriber
     * emits, and exempts the metadata document's own path from authentication — see
     * {@see \Axiam\Sdk\Mcp\McpGuardOptions} for the precomputation and
     * {@see ProtectedResourceMetadataController} for serving the document itself. With
     * `$resourceMetadataUrl` unset (the default), this subscriber behaves byte-for-byte
     * as it did before §28 existed — no header on any response, no status changed, no
     * body changed, no path exempted.
     */
    final class AxiamAuthSubscriber implements \Symfony\Component\EventDispatcher\EventSubscriberInterface
    {
        private const CSRF_COOKIE_NAME = 'axiam_csrf';
        private const CSRF_HEADER_NAME = 'X-CSRF-Token';

        /** @var list<string> */
        private const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

        /** Above Symfony's firewall listener (8), below its router listener (32). */
        private const IDENTIFY_PRIORITY = 9;

        /** @var \WeakMap<\Symfony\Component\HttpFoundation\Request, array{?\Symfony\Component\HttpFoundation\JsonResponse}> */
        private readonly \WeakMap $verdicts;

        private readonly ?McpGuardOptions $mcp;

        /**
         * @param AxiamClient $client Client used to verify the presented token against the
         *                            cached JWKS.
         * @param string      $tenant Tenant slug the verified token's claim must match.
         * @param string|null $resourceMetadataUrl CONTRACT.md §28.5's opt-in option: the
         *                            URL of this resource server's RFC 9728 metadata
         *                            document (the `metadataUrl` a prior
         *                            `Mcp::protectedResourceMetadata(...)` call
         *                            returned). `null` (the default) leaves this
         *                            subscriber's behaviour byte-for-byte unchanged from
         *                            before §28 existed. Setting it REQUIRES `$client`
         *                            to have been constructed with `expectedAudience` —
         *                            refused at construction, naming both options, when
         *                            it was not (§28.5 rule 2).
         */
        public function __construct(
            private readonly AxiamClient $client,
            private readonly string $tenant,
            ?string $resourceMetadataUrl = null,
        ) {
            $client->assertGuardConfigured();
            $this->verdicts = new \WeakMap();
            $this->mcp = $resourceMetadataUrl !== null
                ? McpGuardOptions::build(self::class, $resourceMetadataUrl, $client->expectedAudiences())
                : null;
        }

        /**
         * This subscriber's own CONTRACT.md §28.5 configuration, or `null` when
         * `$resourceMetadataUrl` was not supplied at construction.
         *
         * Public so {@see ProtectedResourceMetadataController} can cross-check that the
         * document it is about to publish agrees with THIS subscriber's own
         * configuration (§28.5 rule 3) when both are wired together — never required,
         * since the two may legitimately be configured in separate processes.
         */
        public function mcpGuardOptions(): ?McpGuardOptions
        {
            return $this->mcp;
        }

        /**
         * The `AxiamClient` this subscriber verifies against — the same accessor
         * {@see \Axiam\Sdk\Mcp\Mcp::checkGuardAgreement()} reads `expectedAudience()`
         * from for the §28.5 rule 3 cross-check.
         */
        public function client(): AxiamClient
        {
            return $this->client;
        }

        /** @return array<string,list<array{string,int}>> */
        public static function getSubscribedEvents(): array
        {
            return [\Symfony\Component\HttpKernel\KernelEvents::REQUEST => [
                ['identify', self::IDENTIFY_PRIORITY],
                ['onKernelRequest', 0],
            ]];
        }

        /**
         * Runs before the firewall: sets `axiam_user` for a request whose credential passes
         * every check, and nothing otherwise. The refusal is left to
         * {@see self::onKernelRequest()}.
         */
        public function identify(\Symfony\Component\HttpKernel\Event\RequestEvent $event): void
        {
            $request = $event->getRequest();
            $this->verdicts[$request] = [$this->authenticate($request)];
        }

        /**
         * Authenticates the inbound request and, for cookie-authenticated writes, enforces CSRF.
         *
         * Sequence: extract the credential (`Authorization: Bearer` first, then the
         * `axiam_access` cookie) → verify the JWT locally against the cached JWKS → enforce the
         * cross-tenant claim check → inject the identity onto the request.
         *
         * CSRF (CONTRACT.md §3a): when the credential came from the COOKIE and the method is
         * state-changing (not GET/HEAD/OPTIONS), the `X-CSRF-Token` header must be present and
         * equal (constant-time) to the `axiam_csrf` cookie, else a 403 response is set on the
         * event. Bearer-authenticated requests are exempt — a cross-site attacker cannot set
         * custom request headers.
         *
         * @param \Symfony\Component\HttpKernel\Event\RequestEvent $event Kernel request event; a
         *        401/403 JSON response is set on it to short-circuit the request on failure.
         */
        public function onKernelRequest(\Symfony\Component\HttpKernel\Event\RequestEvent $event): void
        {
            $request = $event->getRequest();
            // The token was judged by identify() when the dispatcher ran it.
            $verdict = $this->verdicts[$request] ?? [$this->authenticate($request)];
            unset($this->verdicts[$request]);
            if ($verdict[0] !== null) {
                $event->setResponse($verdict[0]);
            }
        }

        /**
         * Judges the request's credential. Sets `axiam_user` and returns `null` when it passes,
         * or returns the 401/403 to answer with.
         */
        private function authenticate(\Symfony\Component\HttpFoundation\Request $request): ?\Symfony\Component\HttpFoundation\JsonResponse
        {
            // CONTRACT.md §28.3 rule 2: the metadata document MUST be reachable with no
            // credential of any kind. Where this subscriber listens on every request
            // (the normal arrangement), it must exempt that one path itself — a
            // document that 401s cannot start the handshake it exists to start.
            if ($this->mcp !== null && $this->mcp->isMetadataDocumentRequest($request->getMethod(), $request->getPathInfo())) {
                return null;
            }

            $credential = \Axiam\Sdk\Auth\CredentialExtractor::extract((string) $request->headers->get('Authorization', ''), $request->cookies->get(\Axiam\Sdk\Auth\CredentialExtractor::ACCESS_COOKIE_NAME));
            if ($credential === null) {
                return $this->unauthorized('missing authentication credentials', credentialPresented: false);
            }

            if (
                $credential['fromCookie']
                && !$this->isSafeRequest($request)
                && !$this->isCsrfValid($request)
            ) {
                return $this->csrfValidationFailed();
            }

            $token = $credential['token'];

            // §10.1 rule 4: the token's tenant_id MUST equal the CONFIGURED tenant. The
            // X-Tenant-ID header is attacker-controlled, so it can only ever NARROW which
            // tenant this request asserts — it can never substitute for, or widen beyond,
            // the tenant this app was configured with. Letting the header pick the
            // expected value would make the whole check vacuous: an attacker would simply
            // present a token for tenant B alongside `X-Tenant-ID: B` and be compared
            // against himself.
            //
            // §10.1 rule 8: the decision is about the CALLER's credential and no other.
            // This calls verifyLocally(), which has no fallback — never
            // verifyLocallyOrFallback(), whose fallback re-verifies THIS APPLICATION's own
            // session and would admit a failed request as the app's own (usually
            // service-account) principal (SEC-085).
            $claims = $this->client->verifyLocally($token, $this->tenant);
            if ($claims === null) {
                return $this->unauthorized('invalid or expired token', credentialPresented: true);
            }

            $requestedTenant = $request->headers->get('X-Tenant-ID');
            if (is_string($requestedTenant) && $requestedTenant !== '' && $requestedTenant !== ($claims['tenant_id'] ?? null)) {
                return $this->unauthorized('invalid or expired token', credentialPresented: true);
            }

            $userId = $claims['sub'] ?? null;
            $claimedTenantId = $claims['tenant_id'] ?? null;
            if (!is_string($userId) || $userId === '' || !is_string($claimedTenantId) || $claimedTenantId === '') {
                // A signature-valid token with a malformed claim shape must still degrade
                // to the standardized 401, never an unhandled error further downstream.
                return $this->unauthorized('invalid or expired token', credentialPresented: true);
            }

            $identity = [
                'user_id' => $userId,
                'tenant_id' => $claimedTenantId,
                // N15 (contract 1.68): `roles` is the token's `roles` claim and nothing else —
                // `null` when it carries none (every require_role then fails closed) — and
                // `scopes` is the `scope` claim, read only by require_scope. Never one from the other.
                'roles' => \Axiam\Sdk\Auth\IdentityClaims::roles($claims),
                'scopes' => \Axiam\Sdk\Auth\IdentityClaims::scopes($claims),
            ];
            // Present only for an admitted UMA permission token (§10.1 rule 14).
            $permissions = \Axiam\Sdk\Auth\IdentityClaims::permissions($claims);
            if ($permissions !== null) {
                $identity['permissions'] = $permissions;
            }
            $request->attributes->set('axiam_user', $identity);

            return null;
        }

        /**
         * True when the method is safe both as routed and as received: `getMethod()` honours a
         * `_method` or `X-HTTP-Method-Override` override, which must not turn off the CSRF check
         * of a `POST`.
         */
        private function isSafeRequest(\Symfony\Component\HttpFoundation\Request $request): bool
        {
            return in_array(strtoupper($request->getMethod()), self::SAFE_METHODS, true)
                && in_array(strtoupper($request->getRealMethod()), self::SAFE_METHODS, true);
        }

        /**
         * Cookie double-submit check (CONTRACT.md §3): the `X-CSRF-Token` header must be
         * present and equal, constant-time (mirrors
         * {@see \Axiam\Sdk\Amqp\Hmac::verify()}'s use of `hash_equals()`), to the
         * `axiam_csrf` cookie value.
         */
        private function isCsrfValid(\Symfony\Component\HttpFoundation\Request $request): bool
        {
            $header = (string) $request->headers->get(self::CSRF_HEADER_NAME, '');
            if ($header === '') {
                return false;
            }

            $cookie = $request->cookies->get(self::CSRF_COOKIE_NAME);
            if (!is_string($cookie) || $cookie === '') {
                return false;
            }

            return hash_equals($cookie, $header);
        }

        private function unauthorized(string $message, bool $credentialPresented): \Symfony\Component\HttpFoundation\JsonResponse
        {
            // CONTRACT.md §10: AuthError -> HTTP 401 with a standardized JSON error
            // body; no raw token value is ever included in the response (mirrors every
            // sibling SDK). The JSON body is UNCHANGED by CONTRACT.md §28 (§28.5 rule
            // 4) — only a header is added, and only when this subscriber was
            // configured for it.
            $response = new \Symfony\Component\HttpFoundation\JsonResponse(
                ['error' => 'authentication_failed', 'message' => $message],
                401,
            );
            if ($this->mcp !== null) {
                $response->headers->set('WWW-Authenticate', $this->mcp->challengeFor401($credentialPresented));
            }

            return $response;
        }

        private function csrfValidationFailed(): \Symfony\Component\HttpFoundation\JsonResponse
        {
            // CONTRACT.md §3/§10: a cookie-sourced credential on a state-changing
            // request without a valid double-submit token is an authorization failure
            // -> HTTP 403, same "AuthzError" shape {@see \Axiam\Sdk\Laravel\AxiamGate::authorize()}
            // (this SDK's sibling Laravel authorization class) uses.
            return new \Symfony\Component\HttpFoundation\JsonResponse(
                ['error' => 'AuthzError', 'message' => 'csrf validation failed'],
                403,
            );
        }
    }
}
