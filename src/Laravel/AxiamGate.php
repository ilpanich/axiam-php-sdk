<?php

declare(strict_types=1);

namespace Axiam\Sdk\Laravel;

use Axiam\Sdk\Auth\IdentityClaims;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ValidationError;
use Symfony\Component\HttpFoundation\JsonResponse;

/**
 * Laravel authorization gate (D-02, CONTRACT.md §1/§10): a one-line delegation to
 * {@see AxiamClient::can()} — the server's additive-only RBAC engine (allow-wins,
 * default-deny, no explicit deny-override) is ALWAYS the authoritative decision-maker.
 * This class never caches a decision beyond the token's own TTL and never implements a
 * client-side deny-override (project RBAC constraint, CLAUDE.md).
 *
 * Zero Illuminate references — this class has no framework dependency of its own (the
 * `JsonResponse` used by {@see self::authorize()} is `Symfony\Component\HttpFoundation`,
 * already a transitive dependency of every Laravel installation via
 * `illuminate/http`/`laravel/framework`, so no new `illuminate/*` package is required to
 * define or test this class). {@see AxiamServiceProvider::boot()} wires this class into
 * both the idiomatic Laravel `Gate::define('axiam', ...)` ability (used by the
 * `can:axiam,<resource>,<action>` route-middleware syntax) and, for apps that prefer not
 * to depend on the full Gate/`illuminate/auth` machinery, {@see self::authorize()} can be
 * called directly as a standalone authorization step.
 */
final class AxiamGate
{
    /**
     * @param AxiamClient $client The client the checks are made with.
     * @param (\Closure(): (array<string,mixed>|null))|null $identity Returns the current
     *        request's `axiam_user`. Required when the client accepts UMA permission tokens,
     *        so that the gate can stay within them (§11.2 rule 12).
     *
     * @throws ValidationError When the client accepts permission tokens and `$identity` is null.
     */
    public function __construct(private readonly AxiamClient $client, private readonly ?\Closure $identity = null)
    {
        if ($identity === null && $client->acceptsPermissionTokens()) {
            throw new ValidationError('AxiamGate: a client with acceptPermissionTokens needs the identity provider');
        }
    }

    /**
     * The ability callback Laravel's `Gate::define('axiam', ...)` registers (D-02): true
     * on allow, false on deny. Laravel's own `can:axiam,<resource>,<action>` middleware
     * (illuminate/auth's `Authorize` middleware) turns a `false` result into a 403
     * response automatically — this method never builds an HTTP response itself.
     */
    public function allows(string $resource, string $action): bool
    {
        // AxiamClient::can() takes (action, resource) (CONTRACT.md §1, SDK-Q09) — this
        // method's own (resource, action) parameter order mirrors Laravel's
        // `can:axiam,<resource>,<action>` middleware syntax and is unaffected.
        $user = $this->identity !== null ? ($this->identity)() : null;
        if ($user === null || !array_key_exists('permissions', $user)) {
            return $this->client->can($action, $resource);
        }

        // A permission token: nothing outside its list, and then the server's decision for
        // the token's user.
        return IdentityClaims::permits($user, $action, $resource)
            && is_string($user['user_id'] ?? null)
            && $this->client->checkAccess($action, $resource, null, $user['user_id']);
    }

    /**
     * A standalone authorization check that returns the 403 response directly (D-02,
     * §10: "AuthzError" -> HTTP 403 with a standardized JSON error body) rather than
     * relying on the full Laravel Gate/`illuminate/auth` `Authorize` middleware pipeline.
     * Returns `null` on allow (caller proceeds to `$next($request)` itself); a
     * {@see JsonResponse} with status 403 on deny.
     */
    public function authorize(string $resource, string $action): ?JsonResponse
    {
        if ($this->allows($resource, $action)) {
            return null;
        }

        return new JsonResponse(
            ['error' => 'AuthzError', 'message' => "forbidden: cannot {$action} {$resource}"],
            403,
        );
    }
}
