<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

/**
 * One role bound to a subject — a group or a service account — in one of the two shapes
 * §27.6.1 addition 2 allows (contract 1.51).
 *
 * A bare role key normalizes to a plain binding via {@see self::from()}, so
 * `->group('eng', 'Engineering', 'desc', roleKeys: ['auditor'])` keeps reading exactly as
 * it did before this class existed.
 *
 * # One role, several scopes (contract 1.75)
 *
 * The server keys an assignment on `(subject, role, resource)`, tenant-wide being a scope of its
 * own, so one subject may be given a role at several resources. For a subject and a role the
 * manifest names, the listed scopes are the **complete** list: `apply()` removes an assignment of
 * that role on a scope that is not listed, one made by hand included. Run `plan()` first. A role
 * the subject's bindings do not name is left alone.
 *
 * Creates run before updates and removes, so moving a role never leaves the subject without it.
 * Changing `inherit` on one scope is still **unassign, then assign**, with the previous binding
 * put back if the assign fails ({@see BindingRebindFailed}). `tenant_scope` (§5.2.3) is not a
 * manifest field: a new assignment carries the one the existing assignments share, and `plan()`
 * fails when they differ. A second scope or a move needs an AXIAM server of contract 1.75.
 */
final class RoleBinding
{
    private function __construct(
        public readonly string $role,
        public readonly ?string $resource,
        public readonly bool $inherit,
    ) {
    }

    /** The role, with no resource — tenant-wide, and so with no inheritance question. */
    public static function role(string $roleKey): self
    {
        return new self($roleKey, null, true);
    }

    /** `$roleKey` at `$resourceKey`, reaching its descendants. */
    public static function at(string $roleKey, string $resourceKey): self
    {
        return new self($roleKey, $resourceKey, true);
    }

    /**
     * `$roleKey` at `$resourceKey` ONLY — "here and no further". Refused by the server
     * (`400`) for a role with `is_global: true`; {@see ManifestValidation} refuses it
     * first when that role is in the manifest.
     */
    public static function atOnly(string $roleKey, string $resourceKey): self
    {
        return new self($roleKey, $resourceKey, false);
    }

    /**
     * Normalizes a builder-supplied entry: a bare role key becomes a plain
     * {@see self::role()} binding; an already-built binding passes through unchanged.
     */
    public static function from(self|string $value): self
    {
        return $value instanceof self ? $value : self::role($value);
    }
}
