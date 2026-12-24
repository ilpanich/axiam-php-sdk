<?php

declare(strict_types=1);

namespace Axiam\Sdk\Grpc;

use Axiam\Sdk\Grpc\Gen\BatchCheckAccessRequest;
use Axiam\Sdk\Grpc\Gen\BatchCheckAccessResponse;
use Axiam\Sdk\Grpc\Gen\CheckAccessRequest;
use Axiam\Sdk\Grpc\Gen\CheckAccessResponse;

/**
 * gRPC authorization transport (CONTRACT.md §1/§6/§9, D-03/D-06/D-12).
 *
 * PITFALL 4 / T-22-16 (`extension_loaded('grpc')` guard, high severity): this class
 * `extends \Grpc\BaseStub`. PHP only resolves an `extends` clause's target when THIS
 * FILE is actually included/executed (which PSR-4 autoloading defers until something
 * references `Axiam\Sdk\Grpc\AuthzGrpcClient` by name) — so simply having this class
 * exist in the SDK never fatals a REST-only runtime. The invariant this SDK MUST
 * preserve is: **nothing outside {@see \Axiam\Sdk\AuthzDispatcher}'s
 * `extension_loaded('grpc')`-guarded branches may ever reference this class name** (not
 * a `use` import that gets executed, not a type-hint on a called method, not an
 * `instanceof` check) — {@see \Axiam\Sdk\AuthzDispatcher} is the ONLY call site in this
 * SDK, and it references this class exclusively inside that guard.
 *
 * No grpc_php_plugin was available in this development sandbox to generate a
 * `*ServiceClient` stub (buf CLI unavailable — see 22-05-SUMMARY.md), so this class
 * hand-implements `CheckAccess`/`BatchCheckAccess` directly against
 * `\Grpc\BaseStub::_simpleRequest()` — the exact same primitive grpc_php_plugin's own
 * generated service-client classes call internally, using the committed message stubs
 * in {@see \Axiam\Sdk\Grpc\Gen}.
 *
 * D-06: this class NEVER re-implements token refresh. `$tokenAccessor` is a
 * non-blocking closure supplied by whatever assembles the client (AxiamClient, a later
 * plan) that reads the CURRENT access token live — the exact same "read live, never
 * cache a second copy" discipline {@see \Axiam\Sdk\Session::accessToken()} already
 * follows for REST. This class never triggers a refresh itself; on an UNAUTHENTICATED
 * gRPC status it surfaces {@see AuthError} and lets the caller's own refresh-and-retry
 * policy (mirroring {@see \Axiam\Sdk\Rest\RefreshMiddleware}'s REST behavior) decide
 * whether to retry.
 *
 * §6/D-12: the channel is ALWAYS constructed via `\Grpc\ChannelCredentials::createSsl()`
 * (strict TLS, system trust roots) or, when `$customCaPem` is supplied, that same
 * factory with the custom CA bytes — the ONLY escape hatch (§6). There is no
 * insecure-channel construction path anywhere in this class.
 *
 * §6.1 (mTLS): when a client identity (`$clientCertPem` + `$clientKey`) is configured it is
 * passed to the SAME `createSsl(rootCerts, privateKey, certChain)` factory, so the channel
 * presents a client certificate for mutual TLS. This is strictly additive — it changes only
 * what the CLIENT presents, never how the server is verified (§6.1.2). The private key arrives
 * wrapped in {@see Sensitive} and is revealed only at the `createSsl()` call site; it is never
 * stored in plaintext, logged, or exposed.
 *
 * §5: `x-tenant-id` metadata is injected on EVERY RPC; `authorization` metadata is
 * added from `$tokenAccessor`; a call without a token is not sent.
 */
final class AuthzGrpcClient extends \Grpc\BaseStub
{
    use GrpcUnaryTransport;

    /**
     * @param string $hostname gRPC target, e.g. "api.axiam.example:9443".
     * @param callable(): (string|null) $tokenAccessor Reads the CURRENT access token
     *        live (shares the Session single-flight refresh mechanism, D-06) — never
     *        caches a copy, never triggers a refresh itself.
     * @param string $tenantId Injected as the `x-tenant-id` metadata key on every RPC (§5).
     * @param string|null $customCaPem PEM-encoded custom CA bundle (§6's ONLY escape
     *        hatch); omit to use the system trust roots.
     * @param string|null $clientCertPem §6.1 (mTLS): PEM client-certificate chain this
     *        channel presents for mutual TLS; omit for bearer-token-only auth. Must be
     *        present together with `$clientKey`.
     * @param \Axiam\Sdk\Core\Sensitive|null $clientKey §6.1/§7 (mTLS): the matching private
     *        key, wrapped in {@see \Axiam\Sdk\Core\Sensitive} so it never leaks; revealed only
     *        to build the channel credentials, never retained in plaintext.
     * @param array<string, mixed> $options Additional `\Grpc\BaseStub` constructor
     *        options (e.g. a caller-supplied per-call deadline); `credentials` is always
     *        set by this constructor and cannot be overridden via `$options`.
     */
    public function __construct(
        string $hostname,
        private readonly mixed $tokenAccessor,
        private readonly string $tenantId,
        private readonly ?string $customCaPem = null,
        ?string $clientCertPem = null,
        ?\Axiam\Sdk\Core\Sensitive $clientKey = null,
        array $options = [],
    ) {
        parent::__construct($hostname, self::channelOptions($this->customCaPem, $clientCertPem, $clientKey, $options));
    }

    /**
     * `CheckAccess` (CONTRACT.md §1). `$tenantId`/`$subjectId` are cross-validated by
     * the server against the verified JWT claims carried in the call's own auth
     * metadata (SEC-003) — a mismatch is rejected server-side with `PERMISSION_DENIED`.
     */
    public function checkAccess(
        string $tenantId,
        string $subjectId,
        string $action,
        string $resourceId,
        ?string $scope = null,
    ): CheckAccessResponse {
        $request = new CheckAccessRequest();
        $request->setTenantId($tenantId);
        $request->setSubjectId($subjectId);
        $request->setAction($action);
        $request->setResourceId($resourceId);
        if ($scope !== null) {
            $request->setScope($scope);
        }

        return $this->unary(
            '/axiam.v1.AuthorizationService/CheckAccess',
            $request,
            self::decoder(CheckAccessResponse::class),
        );
    }

    /** `BatchCheckAccess` (CONTRACT.md §1) — results preserve input order. */
    public function batchCheckAccess(BatchCheckAccessRequest $request): BatchCheckAccessResponse
    {
        return $this->unary(
            '/axiam.v1.AuthorizationService/BatchCheckAccess',
            $request,
            self::decoder(BatchCheckAccessResponse::class),
        );
    }

    private static function grpcServiceLabel(): string
    {
        return 'authz';
    }
}
