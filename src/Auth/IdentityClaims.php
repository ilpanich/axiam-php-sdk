<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

/**
 * Reads the two claims a local role or scope guard decides on, from verified claims
 * (CONTRACT.md §11.2 rule 11, contract 1.68; N15, D-1) — the ONE place both framework
 * bridges ({@see \Axiam\Sdk\Laravel\AxiamMiddleware}, {@see \Axiam\Sdk\Symfony\AxiamAuthSubscriber})
 * get them from, so Laravel and Symfony cannot drift.
 *
 * The two claims are never derived from one another. Before contract 1.68 this SDK built the
 * identity's roles from `roles ?? scope`; a scope is chosen by the *client* and bounded only
 * by its registration, so any user signed in through a client registered for a scope named
 * like an application role passed that role's guard (N15).
 */
final class IdentityClaims
{
    /**
     * The `roles` claim, or `null` when the token has none usable.
     *
     * `null` — the claim is absent, or is not a JSON array of strings — and `[]` — the claim is
     * present and says the subject holds no role — are deliberately different results: both
     * fail every `require_role`, but one means "the application did not request the `roles`
     * scope" and the other "the user holds none" (§11.2 rule 11 (b)).
     *
     * Never reads `scope`, never falls back to any other claim.
     *
     * @param array<string,mixed> $claims Verified claims.
     *
     * @return list<string>|null
     */
    public static function roles(array $claims): ?array
    {
        $roles = $claims['roles'] ?? null;
        if (!is_array($roles) || !array_is_list($roles)) {
            return null;
        }
        foreach ($roles as $role) {
            if (!is_string($role)) {
                return null;
            }
        }

        return $roles;
    }

    /** RFC 4122-shaped UUID, the form of a permission's `resource_id`. */
    private const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD';

    /** The clock skew an entry's `exp` is read with (§10.1 rule 7). */
    private const LEEWAY_SECONDS = JwksVerifier::CLOCK_SKEW_LEEWAY_SECONDS;

    /**
     * The `permissions` claim of a UMA permission token, or `null` when it is not a
     * well-formed list of `{resource_id, resource_scopes, exp}` (§10.1 rule 14).
     *
     * @internal
     *
     * @return list<array{resource_id: string, resource_scopes: list<string>, exp: int}>|null
     */
    public static function parsePermissions(mixed $claim): ?array
    {
        if (!is_array($claim) || !array_is_list($claim)) {
            return null;
        }
        $list = [];
        foreach ($claim as $entry) {
            $entry = $entry instanceof \stdClass ? (array) $entry : $entry;
            if (!is_array($entry)) {
                return null;
            }
            $id = $entry['resource_id'] ?? null;
            $scopes = $entry['resource_scopes'] ?? null;
            $exp = $entry['exp'] ?? null;
            if (
                !is_string($id) || preg_match(self::UUID_PATTERN, $id) !== 1 || !NumericDate::isInRange($exp)
                || !is_array($scopes) || !array_is_list($scopes) || array_filter($scopes, 'is_string') !== $scopes
            ) {
                return null;
            }
            /** @var list<string> $scopes */
            $list[] = ['resource_id' => $id, 'resource_scopes' => $scopes, 'exp' => (int) floor($exp)];
        }

        return $list;
    }

    /**
     * The permissions a guard puts on the identity of a permission token: the unexpired
     * entries, possibly none. `null` for an ordinary token, which has no `permissions` claim.
     *
     * @internal
     *
     * @param array<string,mixed> $claims Verified claims.
     *
     * @return list<array{resource_id: string, resource_scopes: list<string>, exp: int}>|null
     */
    public static function permissions(array $claims): ?array
    {
        if (!array_key_exists('permissions', $claims)) {
            return null;
        }
        $now = time();

        return array_values(array_filter(
            self::parsePermissions($claims['permissions']) ?? [],
            static fn (array $entry): bool => $entry['exp'] > $now - self::LEEWAY_SECONDS,
        ));
    }

    /**
     * The user a guard's `axiam_user` names, or `null` when there is no identity or it names
     * none. A check made without one would be about the application's own account.
     *
     * @internal
     */
    public static function userId(mixed $identity): ?string
    {
        $id = is_array($identity) ? ($identity['user_id'] ?? null) : null;

        return is_string($id) && $id !== '' ? $id : null;
    }

    /**
     * Whether this identity may be asked about `$action` on `$resourceId` at all: always for an
     * ordinary sign-in; for a permission token only when an unexpired entry names both
     * (§11.2 rule 12). The server's decision still follows.
     *
     * @internal
     *
     * @param array<string,mixed> $identity The `axiam_user` request attribute.
     */
    public static function permits(array $identity, string $action, string $resourceId): bool
    {
        if (!array_key_exists('permissions', $identity)) {
            return true;
        }
        foreach (self::permissions($identity) ?? [] as $entry) {
            if (strcasecmp($entry['resource_id'], $resourceId) === 0 && in_array($action, $entry['resource_scopes'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The `scope` claim as a list: the space-separated string of RFC 6749 §3.3, split on single
     * spaces, empty entries dropped. `null` when the claim is absent or not a string.
     *
     * @param array<string,mixed> $claims Verified claims.
     *
     * @return list<string>|null
     */
    public static function scopes(array $claims): ?array
    {
        $scope = $claims['scope'] ?? null;
        if (!is_string($scope)) {
            return null;
        }

        return array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== ''));
    }
}
