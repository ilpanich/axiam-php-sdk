<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

/**
 * One entry in a {@see ManagementPlan}: what would happen to one entity, and why.
 */
final class PlannedChange
{
    /**
     * @param ManifestEntity      $entity The declaration this change is for.
     * @param ChangeAction        $action What would be done.
     * @param array<string,mixed> $fields For an update, ONLY the drifted fields — the
     *                                    sparse body §27.4 rule 5 asks for. Empty
     *                                    otherwise.
     * @param string|null         $id     The server id, when the entity already exists.
     * @param BindingChange|null  $binding Set when this entry is about one role assignment of
     *                                    the group or service account `$entity`, not about the
     *                                    entity itself.
     */
    public function __construct(
        public readonly ManifestEntity $entity,
        public readonly ChangeAction $action,
        public readonly array $fields = [],
        public readonly ?string $id = null,
        public readonly ?BindingChange $binding = null,
    ) {
    }

    /** A one-line rendering, e.g. `create role:auditor`. */
    public function describe(): string
    {
        $line = sprintf('%s %s:%s', $this->action->value, $this->entity->kind->value, $this->entity->key);

        return $this->binding === null ? $line : $line . ' ' . $this->binding->describe();
    }
}
