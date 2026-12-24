<?php

declare(strict_types=1);

namespace Axiam\Sdk\Laravel;

use Axiam\Sdk\Auth\IdentityClaims;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ValidationError;
use Symfony\Component\HttpFoundation\JsonResponse;

/**
 * Laravel authorization gate (D-02, CONTRACT.md §1/§10): asks AXIAM whether the request's
 * **signed-in user** (the `axiam_user` that `axiam.auth` set) may act on a resource. With no
 * user it refuses without a call; it never asks about the application's own account. That
 * account makes the request, so its role must grant `authz:check_as`. The server
 * (default-deny, deny-override) is the authoritative decision-maker.
 *
 * It answers about that user only: the `axiam` ability refuses a question about another named
 * user ({@see self::isRequestUser()}).
 *
 * **Whose answer it is:** the identity in the AXIAM token of the request, not whoever the
 * application itself has signed in; the application's current Laravel user is taken to be that
 * identity. An application must not combine its own login of one person with the AXIAM token of
 * another: the answer would be the token holder's, given for the signed-in one.
 *
 * Zero Illuminate references. {@see AxiamServiceProvider} wires this class into the
 * `Gate::define('axiam', ...)` ability; {@see self::authorize()} can also be called directly.
 */
final class AxiamGate
{
    /**
     * @param AxiamClient $client The client the checks are made with.
     * @param (\Closure(): mixed)|null $identity Returns the current request's `axiam_user`.
     *        Required: the Laravel provider supplies it.
     *
     * @throws ValidationError When `$identity` is null.
     */
    public function __construct(private readonly AxiamClient $client, private readonly ?\Closure $identity = null)
    {
        if ($identity === null) {
            throw new ValidationError(
                'AxiamGate: no identity source, so there is no signed-in user to ask about; pass a closure '
                . "returning the request's axiam_user",
            );
        }
    }

    /**
     * Whether a question the Laravel Gate asks about `$asked` is one about this request's own
     * user (§11.2 rule 13). `Gate::forUser($bob)` and `$bob->can(...)` ask about Bob, and the
     * answer for the request's user is not an answer about Bob.
     *
     * It is the request's own user when `$asked` is `null` (no Laravel user is signed in) or
     * `$signedIn` itself, when it is the same kind of user with the same
     * `getAuthIdentifier()` as `$signedIn`, or when that identifier is the AXIAM user id.
     *
     * @param object|null $asked    The user the Gate hands the ability.
     * @param object|null $signedIn The application's own current Laravel user, if any.
     */
    public function isRequestUser(?object $asked, ?object $signedIn): bool
    {
        if ($asked === null || $asked === $signedIn) {
            return true;
        }
        $id = self::authIdentifier($asked);
        if ($id === null) {
            return false;
        }
        if ($signedIn !== null && $signedIn::class === $asked::class && self::authIdentifier($signedIn) === $id) {
            return true;
        }

        return $id === IdentityClaims::userId($this->identity === null ? null : ($this->identity)());
    }

    /** A Laravel user's identifier as a string; `null` for an object that has none. */
    private static function authIdentifier(object $user): ?string
    {
        $id = method_exists($user, 'getAuthIdentifier') ? $user->getAuthIdentifier() : null;

        return is_int($id) || (is_string($id) && $id !== '') ? (string) $id : null;
    }

    /**
     * The ability callback behind `Gate::define('axiam', ...)`: true when the signed-in user
     * may perform `$action` on `$resource` (a resource UUID). A UMA permission token is held
     * to its own list first (§11.2 rule 12).
     */
    public function allows(string $resource, string $action): bool
    {
        $user = $this->identity === null ? null : ($this->identity)();
        $userId = IdentityClaims::userId($user);

        return $userId !== null
            && IdentityClaims::permits((array) $user, $action, $resource)
            && $this->client->checkAccess($action, $resource, null, $userId);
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
