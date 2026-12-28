<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

use Axiam\Sdk\Management\Models\RoleAssignment;

/**
 * What one role binding entry of a {@see ManagementPlan} is about: one assignment of one role,
 * on one scope, to the entry's group or service account (CONTRACT.md §27.6.1, contract 1.75).
 */
final class BindingChange
{
    /**
     * @param string              $role        The role's name.
     * @param string|null         $resource    The resource's name, or its id when the manifest
     *                                         does not declare it; `null` for the tenant-wide
     *                                         assignment.
     * @param string|null         $resourceId  The resource's id; `null` for the tenant-wide
     *                                         assignment and for a resource not created yet.
     * @param bool                $inherit     For a create or update, the value to be set;
     *                                         for a remove, the value held.
     * @param list<string>|null   $tenantScope The `tenant_scope` carried by a create or update.
     * @param RoleAssignment|null $held        The assignment the server holds on this scope.
     * @param bool                $addsScope   A create for a role the subject already holds on
     *                                         another scope, which a server older than AXIAM 1.8.0 refuses.
     * @param string|null         $resourceKey The manifest key of a declared resource; two can
     *                                         share a name under different parents.
     */
    public function __construct(
        public readonly string $role,
        public readonly ?string $resource,
        public readonly ?string $resourceId,
        public readonly bool $inherit,
        public readonly ?array $tenantScope = null,
        public readonly ?RoleAssignment $held = null,
        public readonly bool $addsScope = false,
        public readonly ?string $resourceKey = null,
    ) {
    }

    /** E.g. `role editor at Folder`, or `role editor tenant-wide`. */
    public function describe(): string
    {
        $scope = $this->resource === null ? 'tenant-wide' : 'at ' . $this->resource;
        $tenants = $this->tenantScope === null ? '' : ' (tenant_scope ' . implode(', ', $this->tenantScope) . ')';

        return sprintf('role %s %s%s', $this->role, $scope, $tenants);
    }
}
