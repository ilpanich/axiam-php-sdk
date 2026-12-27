<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management;

use Axiam\Sdk\Management\Models\AssignRoleToGroupRequest;
use Axiam\Sdk\Management\Models\AssignRoleToServiceAccountRequest;
use Axiam\Sdk\Management\Models\AssignRoleToUserRequest;
use Axiam\Sdk\Management\Models\ParseSamlSpMetadata;

/**
 * Local checks the generated §27 surface runs before any I/O (generator table `PRECHECKS`).
 *
 * Only where the contract requires the SDK itself to refuse: everything else is the server's
 * to validate (§27.4 rule 4's reason — a client-side copy of a server rule drifts). Nothing
 * here performs I/O.
 */
final class ManagementChecks
{
    /**
     * CONTRACT.md §29.2: `ParseSamlSpMetadata` is **exactly one** of `metadata_xml` and
     * `metadata_url`. Both or neither is a local {@see ValidationError}, raised before any
     * request — never a request the server refuses.
     *
     * @throws ValidationError when both or neither is set.
     */
    public static function parseSpMetadataExactlyOne(ParseSamlSpMetadata $body): void
    {
        $xml = $body->metadataXml !== null;
        $url = $body->metadataUrl !== null;
        if ($xml === $url) {
            $why = $xml
                ? 'set exactly one of metadata_xml and metadata_url, not both'
                : 'set exactly one of metadata_xml and metadata_url';
            throw new ValidationError(
                sprintf('saml.parse_sp_metadata: %s (CONTRACT.md §29.2)', $why),
                [new FieldError($xml ? 'metadata_xml' : 'metadata_url', $why)],
            );
        }
    }

    /** §5.2.3 rule 1 for `roles.assign_to_user`. @throws ValidationError */
    public static function tenantScopeNotEmptyForUser(AssignRoleToUserRequest $body): void
    {
        self::tenantScopeNotEmpty('roles.assign_to_user', $body->tenantScope);
    }

    /** §5.2.3 rule 1 for `roles.assign_to_group`. @throws ValidationError */
    public static function tenantScopeNotEmptyForGroup(AssignRoleToGroupRequest $body): void
    {
        self::tenantScopeNotEmpty('roles.assign_to_group', $body->tenantScope);
    }

    /** §5.2.3 rule 1 for `roles.assign_to_service_account`. @throws ValidationError */
    public static function tenantScopeNotEmptyForServiceAccount(AssignRoleToServiceAccountRequest $body): void
    {
        self::tenantScopeNotEmpty('roles.assign_to_service_account', $body->tenantScope);
    }

    /**
     * CONTRACT.md §5.2.3 rule 1: the server refuses an empty `tenant_scope`, and leaving the
     * field out instead would assign the role for every tenant of the organization. An empty
     * list is a local {@see ValidationError} and nothing is sent; `null` means no restriction.
     *
     * @param list<string>|null $scope
     *
     * @throws ValidationError
     */
    private static function tenantScopeNotEmpty(string $operation, ?array $scope): void
    {
        if ($scope !== []) {
            return;
        }
        $why = 'an empty list names no tenant; pass null to assign for every tenant the role reaches';

        throw new ValidationError(
            sprintf('%s: tenant_scope: %s (CONTRACT.md §5.2.3)', $operation, $why),
            [new FieldError('tenant_scope', $why)],
        );
    }
}
