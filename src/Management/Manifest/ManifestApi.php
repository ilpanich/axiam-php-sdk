<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

use Axiam\Sdk\Management\ConflictError;
use Axiam\Sdk\Management\ManagementApi;
use Axiam\Sdk\Management\Models;
use Axiam\Sdk\Management\NotFoundError;
use Axiam\Sdk\Management\Page;
use Axiam\Sdk\Management\PageRequest;
use Axiam\Sdk\Management\ValidationError;

/**
 * Plans and applies a §27.6 manifest (CONTRACT.md §27.6, §27.7).
 *
 * Two operations, with deliberately different risk profiles:
 *
 * - {@see self::plan()} **writes nothing.** It reads the tenant and reports the
 *   difference. Safe against production, safe in CI, safe to run on a schedule.
 * - {@see self::apply()} performs the plan, **stopping at the first failure and NOT
 *   rolling back** (§27.7). What already landed stays landed, and the returned
 *   {@see ApplyReport} says exactly what that was.
 *
 * Both build on the ordinary §27 namespace handles — there is no separate manifest
 * endpoint on the server, and this class invents no wire protocol. It is a client-side
 * convergence loop over operations the imperative surface already exposes, which is why
 * everything §27.8 guarantees about that surface (CSRF, cookies, tenant header, TLS,
 * retry, telemetry) holds here too.
 */
final class ManifestApi
{
    /** Page size used when reading existing state; large enough to make one call usual. */

    /**
     * @param ManagementApi $management The management surface to read and write through.
     */
    public function __construct(
        private readonly ManagementApi $management,
        private readonly ?\Closure $pinned = null,
    ) {
    }

    /**
     * The `network` half of the manifest (CONTRACT.md §27.6.2): its reads and writes go
     * through the same generated {@see \Axiam\Sdk\Management\NetworkApi} handle, so the
     * transport's guarantees hold for it unchanged.
     */
    private function network(): NetworkReconciler
    {
        return new NetworkReconciler($this->management->network());
    }

    /**
     * Computes what an apply would do. Sends only reads.
     *
     * @throws ManifestException when the manifest is incoherent (checked before any read).
     */
    public function plan(ManagementManifest $manifest): ManagementPlan
    {
        // §9 rule 10: one operation of many requests, all under one session.
        $pinned = $this->pinned === null ? $this : new self(($this->pinned)());

        return $pinned->planPinned($manifest);
    }

    private function planPinned(ManagementManifest $manifest): ManagementPlan
    {
        // Validate BEFORE any read — a dangling reference or a cycle must be refused
        // with zero wire calls, and ordered()'s side effect (thrown or not) is exactly
        // that check. apply() relies on this too: it calls plan() first.
        $manifest->ordered();

        $existing = $this->currentState($manifest);
        $plan = $this->planAgainst($manifest, $existing);

        // CONTRACT 1.52 N6.4 (C-12): "plan reports a binding Update, not only apply."
        // A read-only pass, ADDITIVE to planAgainst()'s field-level drift — never
        // called by apply() (which calls planAgainst() directly, never this method),
        // so apply()'s own wire sequence is byte-for-byte unaffected by it.
        $ids = $this->seedIds($existing);
        $bindings = $this->planBindings($manifest, $ids);
        $changes = [];
        foreach ($this->withPendingGrants($manifest, $plan, $ids)->changes as $change) {
            array_push($changes, $change, ...($bindings[self::subjectKey($change->entity)] ?? []));
        }

        return new ManagementPlan($changes);
    }

    /**
     * Upgrades a Role's `PlannedChange` to `Update`, with a `grants` entry in its `$drift`
     * naming exactly the pending subset, when the manifest declares a grant that the server does
     * not hold as stated. A `Create`d role is left alone: `Create` already says every grant is new.
     * Read-only.
     *
     * @param array<string,array<string,string>> $ids
     */
    private function withPendingGrants(ManagementManifest $manifest, ManagementPlan $plan, array $ids): ManagementPlan
    {
        $changes = [];
        foreach ($plan->changes as $change) {
            $entity = $change->entity;
            if ($change->action === ChangeAction::Create || $entity->kind !== ManifestKind::Role
                || ($entity->fields['grants'] ?? []) === []
                || ($pending = $this->pendingGrants($entity, $manifest, $ids)) === []
            ) {
                $changes[] = $change;
                continue;
            }

            $drift = $change->fields;
            $drift['grants'] = array_map(static fn (array $grant): string => $grant[1] ?? 'allow', $pending);
            $changes[] = new PlannedChange($entity, ChangeAction::Update, $drift, $change->id);
        }

        return new ManagementPlan($changes);
    }

    /**
     * The declared grants of `$roleEntity` that the server does not hold as stated (CONTRACT.md
     * §27.6.1 item 5): missing, or held with another `effect`. Read-only, and shared by
     * `plan()` and `apply()`. An effect of `null` is not stated and matches either one. This
     * manifest states no scopes, so they are never compared.
     *
     * @param array<string,array<string,string>> $ids
     *
     * @return array<string,array{string, ?string, ?Models\ResolvedPermissionGrant}>
     *         permission KEY => permission id, stated effect, and the grant held today
     */
    private function pendingGrants(ManifestEntity $roleEntity, ManagementManifest $manifest, array $ids): array
    {
        /** @var array<string,?string> $grants */
        $grants = $roleEntity->fields['grants'] ?? [];
        if ($grants === []) {
            return [];
        }

        $roleId = $this->resolveId($ids, ManifestKind::Role, $roleEntity->name);
        $held = [];
        foreach ($this->management->roles()->listPermissions($roleId) as $grant) {
            $held[$grant->permission->id] = $grant;
        }

        $pending = [];
        foreach ($grants as $permissionKey => $effect) {
            $permission = $this->findEntityByKey($manifest, ManifestKind::Permission, $permissionKey);
            $permissionId = $this->resolveId($ids, ManifestKind::Permission, $permission->name);
            $current = $held[$permissionId] ?? null;
            if ($current === null || ($effect !== null && $current->effect->value !== $effect)) {
                $pending[$permissionKey] = [$permissionId, $effect, $current];
            }
        }

        return $pending;
    }

    /**
     * The role binding entries of every group and service account (CONTRACT.md §27.6.1,
     * contract 1.75), keyed by subject and in the order `apply()` performs them. The natural
     * key is `(subject, role, resource)`, read over ALL of the subject's assignments. Read-only.
     *
     * @param array<string,array<string,string>> $ids What already exists, by kind and name.
     *
     * @return array<string,list<PlannedChange>>
     *
     * @throws ManifestException when a new assignment has no single `tenant_scope` to carry.
     */
    private function planBindings(ManagementManifest $manifest, array $ids): array
    {
        $plan = [];
        foreach ($manifest->ordered() as $entity) {
            /** @var list<RoleBinding> $bindings */
            $bindings = $entity->fields['roles'] ?? [];
            if (($entity->kind !== ManifestKind::Group && $entity->kind !== ManifestKind::ServiceAccount)
                || $bindings === []
            ) {
                continue;
            }

            $subjectId = $ids[$entity->kind->value][$entity->name] ?? null;
            $current = [];
            if ($subjectId !== null) {
                $current = $entity->kind === ManifestKind::Group
                    ? $this->management->groups()->listRoles($subjectId)
                    : $this->management->serviceAccounts()->listRoles($subjectId);
            }

            $byRole = [];
            foreach ($bindings as $binding) {
                $byRole[$binding->role][] = $binding;
            }

            $changes = [];
            foreach ($byRole as $roleKey => $listed) {
                array_push($changes, ...$this->planRole($entity, (string) $roleKey, $listed, $current, $manifest, $ids));
            }
            $plan[self::subjectKey($entity)] = $changes;
        }

        return $plan;
    }

    /**
     * One subject's entries for one role: unchanged, then creates, updates and removes.
     *
     * @param list<RoleBinding>                  $listed  The scopes the manifest lists.
     * @param list<Models\RoleAssignment>        $current All of the subject's assignments.
     * @param array<string,array<string,string>> $ids
     *
     * @return list<PlannedChange>
     */
    private function planRole(
        ManifestEntity $subject,
        string $roleKey,
        array $listed,
        array $current,
        ManagementManifest $manifest,
        array $ids,
    ): array {
        $role = $this->findEntityByKey($manifest, ManifestKind::Role, $roleKey);
        $roleId = $ids[ManifestKind::Role->value][$role->name] ?? null;
        $held = [];
        foreach ($current as $assignment) {
            if ($assignment->role->id === $roleId) {
                $held[$assignment->resourceId ?? ''] = $assignment;
            }
        }
        // `resource_id => name`, for the resources the manifest declares.
        $names = [];
        foreach ($ids[ManifestKind::Resource->value] ?? [] as $key => $id) {
            $names[$id] = $this->findEntityByKey($manifest, ManifestKind::Resource, (string) $key)->name;
        }

        $subjectId = $ids[$subject->kind->value][$subject->name] ?? null;
        $entry = static fn (ChangeAction $action, BindingChange $binding): PlannedChange
            => new PlannedChange($subject, $action, [], $subjectId, $binding);

        $unchanged = $creates = $updates = [];
        $kept = [];
        foreach ($listed as $binding) {
            $resource = null;
            $resourceId = null;
            if ($binding->resource !== null) {
                $resource = $this->findEntityByKey($manifest, ManifestKind::Resource, $binding->resource)->name;
                $resourceId = $ids[ManifestKind::Resource->value][$binding->resource] ?? null;
            }
            // A resource that does not exist yet has no id, and matches no assignment: not
            // the tenant-wide one either.
            $scope = $binding->resource === null ? '' : $resourceId;
            $existing = $scope === null ? null : ($held[$scope] ?? null);

            if ($existing === null) {
                $creates[] = [$resource, $resourceId, $binding->inherit, $binding->resource];
                continue;
            }
            $kept[(string) $scope] = true;
            // Assignments written before `inherit` existed report `null`, which means `true`.
            $same = ($existing->inherit ?? true) === $binding->inherit;
            $change = new BindingChange(
                $role->name,
                $resource,
                $resourceId,
                $binding->inherit,
                $existing->tenantScope,
                $existing,
                resourceKey: $binding->resource,
            );
            if (!$same) {
                self::requireCarriable($subject, $role, $existing);
            }
            if ($same) {
                $unchanged[] = $entry(ChangeAction::Unchanged, $change);
            } else {
                $updates[] = $entry(ChangeAction::Update, $change);
            }
        }

        $carried = $creates === [] ? null : $this->carriedTenantScope($subject, $role, array_values($held));
        $creates = array_map(static fn (array $c): PlannedChange => $entry(
            ChangeAction::Create,
            new BindingChange($role->name, $c[0], $c[1], $c[2], $carried, null, $held !== [], $c[3]),
        ), $creates);

        $gone = array_diff_key($held, $kept);
        ksort($gone, SORT_STRING); // the tenant-wide one first, then by resource id
        $removes = [];
        foreach ($gone as $assignment) {
            $id = $assignment->resourceId;
            $removes[] = $entry(ChangeAction::Remove, new BindingChange(
                $role->name,
                $id === null ? null : (string) ($names[$id] ?? $id),
                $id,
                $assignment->inherit ?? true,
                null,
                $assignment,
            ));
        }

        return [...$unchanged, ...$creates, ...$updates, ...$removes];
    }

    /**
     * The `tenant_scope` a new assignment of a role carries: the one every assignment the
     * subject already holds of it has (§5.2.3: being silent must not widen anybody's reach).
     *
     * @param list<Models\RoleAssignment> $held
     *
     * @return list<string>|null
     *
     * @throws ManifestException when they are not all the same.
     */
    private function carriedTenantScope(ManifestEntity $subject, ManifestEntity $role, array $held): ?array
    {
        $scopes = [];
        foreach ($held as $assignment) {
            self::requireCarriable($subject, $role, $assignment);
            $scope = $assignment->tenantScope;
            $set = $scope ?? [];
            sort($set);
            $scopes[implode(',', array_unique($set))] = $scope;
        }
        if (count($scopes) > 1) {
            throw new ManifestException(sprintf(
                '%s "%s" holds role "%s" with different tenant_scope values, so a new assignment has none '
                . 'to carry; make that one assignment with roles()->assignTo...(), stating tenantScope',
                $subject->kind->value,
                $subject->name,
                $role->name,
            ));
        }

        return $scopes === [] ? null : reset($scopes);
    }

    /**
     * An assignment the server holds with an empty `tenant_scope` cannot be carried to a new one:
     * left out it would reach every tenant, and an empty list is refused (§5.2.3 rule 1).
     *
     * @throws ManifestException
     */
    private static function requireCarriable(
        ManifestEntity $subject,
        ManifestEntity $role,
        Models\RoleAssignment $held,
    ): void {
        if ($held->tenantScope === []) {
            throw new ManifestException(sprintf(
                '%s "%s" holds role "%s" with an empty tenant_scope, which cannot be carried to a new '
                . 'assignment; remove or replace that assignment first',
                $subject->kind->value,
                $subject->name,
                $role->name,
            ));
        }
    }

    private static function subjectKey(ManifestEntity $entity): string
    {
        return $entity->kind->value . ':' . $entity->key;
    }

    /**
     * §27.6.2 item 4 (contract 1.62): an `Update` of a profile carries the read's members the
     * manifest does not state, so an open-enum member the read holds as a value this SDK has no
     * name for (it decodes to `Unknown`, whose spelling is empty) cannot be carried — and
     * leaving it out would write the server's default over a value nobody stated. It is
     * refused here, at `plan`, which has sent nothing but `GET`s, so no manifest is half-applied.
     * A manifest that states the member resolves it.
     *
     * @param array<string,mixed> $current The profile as read.
     *
     * @throws ValidationError when an unstated member of the read is an unrecognised value.
     */
    private static function refuseUnknownCarriedMember(ManifestEntity $entity, array $current): void
    {
        foreach (['termination_action', 'service_type'] as $member) {
            if (($current[$member] ?? null) === '' && !\array_key_exists($member, $entity->fields)) {
                // The SDK keeps the raw string (C163-10, contract 1.64 §34.8 (c)): quote it.
                $raw = $current[NetworkReconciler::UNRECOGNISED_KEY][$member] ?? null;
                throw new ValidationError(sprintf(
                    'network profile "%s": the server holds a %s %s this SDK does not recognise and the manifest does not state one; '
                    . 'state the member, or upgrade the SDK',
                    $entity->name,
                    $member,
                    \is_string($raw)
                        // Server data in a message: capped, and escaped so a quote, a newline or a
                        // control character cannot reach a log as itself (C164-21).
                        ? (string) json_encode(mb_substr($raw, 0, 64), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)
                        : '(value unknown)',
                ));
            }
        }
    }

    /**
     * {@see self::plan()}'s computation against an ALREADY-READ `$existing` — the seam
     * {@see self::apply()} uses so its own single `currentState()` read serves both the
     * plan and {@see self::seedIds()}. Reading it twice per apply would not be WRONG,
     * only wasteful and, worse, a silent behaviour change for every existing caller that
     * counts requests against a fixed mock queue.
     *
     * @param array<string,array<string,array<string,mixed>>> $existing kind => name => object
     */
    private function planAgainst(ManagementManifest $manifest, array $existing): ManagementPlan
    {
        $ordered = $manifest->ordered();

        $changes = [];
        foreach ($ordered as $entity) {
            $current = $this->currentRow($entity, $manifest, $existing);

            if ($current === null) {
                $changes[] = new PlannedChange($entity, ChangeAction::Create);
                continue;
            }

            $drift = $entity->drift($current);
            // `grants` and `roles` are manifest-side concepts describing edges, not
            // columns on the server's object, so they never count as field drift.
            unset($drift['grants'], $drift['roles']);

            if ($drift !== [] && $entity->kind === ManifestKind::NetworkProfile) {
                self::refuseUnknownCarriedMember($entity, $current);
            }

            $id = \is_string($current['id'] ?? null) ? $current['id'] : null;
            $changes[] = $drift === []
                ? new PlannedChange($entity, ChangeAction::Unchanged, [], $id)
                : new PlannedChange($entity, ChangeAction::Update, $drift, $id);
        }

        return new ManagementPlan($changes);
    }

    /**
     * The server object `$entity` is matched to, or `null` when it has none.
     *
     * Everything is matched by its `name`, except a `network_profile`, whose natural key is
     * its SEGMENT (CONTRACT.md §27.6.2 item 1): it is found under the segment's own key.
     *
     * @param array<string,array<string,array<string,mixed>>> $existing kind => name => object
     * @return array<string,mixed>|null
     */
    private function currentRow(ManifestEntity $entity, ManagementManifest $manifest, array $existing): ?array
    {
        if ($entity->kind === ManifestKind::NetworkProfile) {
            $segment = $this->findEntityByKey($manifest, ManifestKind::NetworkSegment, (string) $entity->segment);

            return $existing[$entity->kind->value][$segment->name] ?? null;
        }

        return $existing[$entity->kind->value][self::idKey($entity)] ?? null;
    }

    /**
     * What an entity's row and id are filed under: its `name`, except a resource's manifest-local
     * key — a resource's name is unique only within its parent (§27.6 rule 2).
     */
    private static function idKey(ManifestEntity $entity): string
    {
        return $entity->kind === ManifestKind::Resource ? $entity->key : $entity->name;
    }

    /**
     * Applies a manifest, stopping at the first failure.
     *
     * Re-plans internally rather than taking a plan as an argument, so what is applied is
     * computed against the tenant's state NOW. A plan handed in from an earlier run
     * describes a tenant that may have moved since, and applying it would either duplicate
     * work or fail on a conflict — either way acting on a world that no longer exists.
     *
     * Role bindings follow {@see RoleBinding}: for a subject and role the manifest names, the
     * listed scopes are the complete list, and an assignment on any other scope is removed.
     *
     * Two phases. First, every entity's own Create/Update lands, in the manifest's
     * derived order — this is §27.6 rule 5's ordering, and it is what makes the second
     * phase possible: a role exists before anything tries to grant it a permission. Second,
     * §13 row 17's fix: role permission grants (a grant with another `effect` is replaced, one
     * the manifest does not list is kept) and role bindings are
     * reconciled for every role, group and service account the manifest declares them for, whether or not that role/group's OWN fields
     * needed a Create or Update. A role that already exists, unchanged, with a grant added
     * to the manifest since the last apply still gets that grant on this run.
     *
     * @throws ManifestException when the manifest is incoherent (checked before any write).
     */
    public function apply(ManagementManifest $manifest): ApplyReport
    {
        // §9 rule 10: one operation of many requests, all under one session.
        $pinned = $this->pinned === null ? $this : new self(($this->pinned)());

        return $pinned->applyPinned($manifest);
    }

    private function applyPinned(ManagementManifest $manifest): ApplyReport
    {
        // Validate before any read — see plan()'s identical guard.
        $manifest->ordered();

        // ONE read, shared by the plan and by seedIds() below — see planAgainst()'s doc.
        $existing = $this->currentState($manifest);
        $plan = $this->planAgainst($manifest, $existing);
        $pending = $plan->pending();
        $ids = $this->seedIds($existing);
        // Before the first write, so that a binding the plan cannot express stops everything.
        $bindings = $this->planBindings($manifest, $ids);

        // Grown as a `CreateServiceAccount` step runs — see applyServiceAccount(). Threaded
        // into EVERY return below, success or failure, because the secret it carries is
        // real the moment the server answers, whatever a LATER step in the same apply does
        // (§27.5 rule 5).
        $createdServiceAccounts = [];

        // The `network` rows `plan` read, and the segment versions this apply moves as it
        // writes (§27.6.2 item 4) — a profile is written against the NEWEST of them.
        $networkState = new NetworkApplyState($existing);

        $applied = [];
        foreach ($pending as $index => $change) {
            try {
                $ids[$change->entity->kind->value][self::idKey($change->entity)]
                    = $this->perform($change, $manifest, $ids, $createdServiceAccounts, $networkState);
            } catch (\Throwable $failure) {
                // §27.7: stop here, do not undo what landed. The report is the recovery
                // tool; see ApplyReport's class doc for why an automatic rollback would
                // be the wrong reflex.
                return new ApplyReport(
                    $applied,
                    $change,
                    $failure,
                    array_values(\array_slice($pending, $index + 1)),
                    $createdServiceAccounts,
                );
            }
            $applied[] = $change;
        }

        $edges = $this->pendingEdgeReconciliations($plan, $bindings);
        foreach ($edges as $index => $edgeChange) {
            try {
                if ($edgeChange->binding === null) {
                    $sentAny = $this->reconcileRoleGrants($edgeChange->entity, $manifest, $ids);
                } else {
                    $this->performBinding($edgeChange, $edgeChange->binding, $manifest, $ids);
                    $sentAny = true;
                }
            } catch (\Throwable $failure) {
                return new ApplyReport(
                    $applied,
                    $edgeChange,
                    $failure,
                    array_values(\array_slice($edges, $index + 1)),
                    $createdServiceAccounts,
                );
            }
            // Recorded only when something actually reached the wire — a role/group
            // whose grants/bindings already matched is exactly as unremarkable as an
            // entity whose own fields already matched, which perform() never sees.
            if ($sentAny) {
                $applied[] = $edgeChange;
            }
        }

        return new ApplyReport($applied, createdServiceAccounts: $createdServiceAccounts);
    }

    /**
     * Performs one planned change, returning the server's id for it.
     *
     * An update sends ONLY the drifted fields — the sparse body of §27.4 rule 5. Sending
     * the whole declaration instead would overwrite fields the manifest never mentioned
     * with whatever the manifest happens to imply about them.
     *
     * @param array<string,array<string,string>> $ids kind => name => id, for every entity
     *        applied so far this run (plus everything {@see self::seedIds()} found
     *        already existing) — how a resource's `parent_id` is resolved from its
     *        manifest-local parent KEY (§13 row 17 defect b).
     * @param list<Models\ServiceAccountCreatedResponse> $createdServiceAccounts Appended
     *        to when this step creates a service account — see {@see self::apply()}.
     * @param NetworkApplyState $networkState What `plan` read of the `network` namespace, and
     *        the segment versions this apply has written — see {@see NetworkReconciler}.
     */
    private function perform(
        PlannedChange $change,
        ManagementManifest $manifest,
        array $ids,
        array &$createdServiceAccounts,
        NetworkApplyState $networkState,
    ): string {
        $entity = $change->entity;
        $fields = $change->action === ChangeAction::Create ? $entity->fields : $change->fields;

        return match ($entity->kind) {
            ManifestKind::Resource => $this->applyResource($change, $fields, $manifest, $ids),
            ManifestKind::Permission => $this->applyPermission($change, $fields),
            ManifestKind::Role => $this->applyRole($change, $fields),
            ManifestKind::Group => $this->applyGroup($change, $fields),
            ManifestKind::ServiceAccount => $this->applyServiceAccount($change, $fields, $createdServiceAccounts),
            ManifestKind::NetworkPolicy => $this->network()->applyPolicy($entity->fields, $networkState),
            ManifestKind::NetworkSegment => $this->network()->applySegment($change, $entity, $networkState),
            ManifestKind::NetworkProfile => $this->applyNetworkProfile($change, $manifest, $ids, $networkState),
        };
    }

    /**
     * Creates or replaces one segment's reply profile (CONTRACT.md §27.6.2), returning its id.
     *
     * The profile is addressed by its segment's id — read, or just returned by the write
     * that created the segment earlier in this same apply (§27.6 rule 5 puts segments first).
     *
     * @param array<string,array<string,string>> $ids
     */
    private function applyNetworkProfile(
        PlannedChange $change,
        ManagementManifest $manifest,
        array $ids,
        NetworkApplyState $networkState,
    ): string {
        $segment = $this->findEntityByKey($manifest, ManifestKind::NetworkSegment, (string) $change->entity->segment);
        $segmentId = $this->resolveId($ids, ManifestKind::NetworkSegment, $segment->name);

        return $this->network()->applyProfile($change, $change->entity, $segment->name, $segmentId, $networkState);
    }

    /**
     * Creates or updates one resource, returning its id.
     *
     * §13 row 17 defect (b): on Create, resolves the resource's PARENT — its manifest-local
     * key, carried as {@see ManifestEntity::$depends}'s one entry for a resource with a
     * parent (see {@see ManifestBuilder::resource()}) — to the parent's server id via `$ids`,
     * and sends it as `parent_id`. The parent is guaranteed to exist by this point: §27.6
     * rule 5 sorts resources topologically, so a parent is always applied (and its id
     * recorded into `$ids`) before any child that names it.
     *
     * @param array<string,mixed> $fields
     * @param array<string,array<string,string>> $ids
     */
    private function applyResource(PlannedChange $change, array $fields, ManagementManifest $manifest, array $ids): string
    {
        $resources = $this->management->resources();

        if ($change->action === ChangeAction::Create) {
            $created = $resources->create(new Models\CreateResourceRequest(
                name: self::str($fields, 'name'),
                resourceType: self::str($fields, 'resource_type'),
                metadata: $fields['metadata'] ?? null,
                parentId: $this->resolveParentId($change->entity, $manifest, $ids),
            ));

            return $created->id;
        }

        $updated = $resources->update((string) $change->id, new Models\UpdateResourceRequest(
            name: isset($fields['name']) ? self::str($fields, 'name') : null,
            resourceType: isset($fields['resource_type']) ? self::str($fields, 'resource_type') : null,
            metadata: $fields['metadata'] ?? null,
        ));

        return $updated->id;
    }

    /**
     * The parent resource's server id for `$entity`, or `null` when it declares none.
     *
     * `$entity->depends` holds exactly the parent's manifest-local key for a resource with
     * one ({@see ManifestBuilder::resource()}) — nothing else contributes a `depends` entry
     * for a resource, so its presence/absence IS the parent question.
     *
     * @param array<string,array<string,string>> $ids
     */
    private function resolveParentId(ManifestEntity $entity, ManagementManifest $manifest, array $ids): ?string
    {
        $parentKey = $entity->depends[0] ?? null;
        if ($parentKey === null) {
            return null;
        }

        return $this->resolveId($ids, ManifestKind::Resource, $parentKey);
    }

    /**
     * Creates or updates one permission, returning its id.
     *
     * @param array<string,mixed> $fields
     */
    private function applyPermission(PlannedChange $change, array $fields): string
    {
        $permissions = $this->management->permissions();

        if ($change->action === ChangeAction::Create) {
            $created = $permissions->create(new Models\CreatePermissionRequest(
                action: self::str($fields, 'action'),
                description: self::str($fields, 'description'),
            ));

            return $created->id;
        }

        $updated = $permissions->update((string) $change->id, new Models\UpdatePermissionRequest(
            action: isset($fields['action']) ? self::str($fields, 'action') : null,
            description: isset($fields['description']) ? self::str($fields, 'description') : null,
        ));

        return $updated->id;
    }

    /**
     * Creates or updates one role, returning its id. Grant reconciliation happens
     * separately — see {@see self::reconcileRoleGrants()} — so a role that already exists,
     * unchanged, still gets a grant added to the manifest since the last apply.
     *
     * @param array<string,mixed> $fields
     */
    private function applyRole(PlannedChange $change, array $fields): string
    {
        $roles = $this->management->roles();

        if ($change->action === ChangeAction::Create) {
            $created = $roles->create(new Models\CreateRoleRequest(
                description: self::str($fields, 'description'),
                isGlobal: (bool) ($fields['is_global'] ?? false),
                name: self::str($fields, 'name'),
            ));

            return $created->id;
        }

        $updated = $roles->update((string) $change->id, new Models\UpdateRole(
            description: isset($fields['description']) ? self::str($fields, 'description') : null,
            isGlobal: isset($fields['is_global']) ? (bool) $fields['is_global'] : null,
            name: isset($fields['name']) ? self::str($fields, 'name') : null,
        ));

        return $updated->id;
    }

    /**
     * Creates or updates one group, returning its id. Role-binding reconciliation
     * happens separately — see {@see self::performBinding()}.
     *
     * @param array<string,mixed> $fields
     */
    private function applyGroup(PlannedChange $change, array $fields): string
    {
        $groups = $this->management->groups();

        if ($change->action === ChangeAction::Create) {
            $created = $groups->create(new Models\CreateGroupRequest(
                description: self::str($fields, 'description'),
                name: self::str($fields, 'name'),
                metadata: $fields['metadata'] ?? null,
            ));

            return $created->id;
        }

        $updated = $groups->update((string) $change->id, new Models\UpdateGroup(
            description: isset($fields['description']) ? self::str($fields, 'description') : null,
            name: isset($fields['name']) ? self::str($fields, 'name') : null,
            metadata: $fields['metadata'] ?? null,
        ));

        return $updated->id;
    }

    /**
     * Creates or updates one service account, returning its id (CONTRACT.md §27.6.1
     * addition 3, contract 1.51). Role-binding reconciliation happens separately — see
     * {@see self::performBinding()}.
     *
     * `description` is the only field an `Update` sends — `name`/`status` are never
     * manifest fields here (see {@see ManifestBuilder::serviceAccount()}) — and a
     * `Create`'s response, `client_secret` included, is appended to `$createdServiceAccounts`
     * for {@see ApplyReport} to carry, the ONE time that secret is ever returned. `apply()`
     * never calls `rotateSecret()`.
     *
     * @param array<string,mixed> $fields
     * @param list<Models\ServiceAccountCreatedResponse> $createdServiceAccounts
     */
    private function applyServiceAccount(PlannedChange $change, array $fields, array &$createdServiceAccounts): string
    {
        $accounts = $this->management->serviceAccounts();

        if ($change->action === ChangeAction::Create) {
            $created = $accounts->create(new Models\CreateServiceAccountRequest(
                name: self::str($fields, 'name'),
                description: isset($fields['description']) ? self::str($fields, 'description') : null,
            ));
            $createdServiceAccounts[] = $created;

            return $created->id;
        }

        $updated = $accounts->update((string) $change->id, new Models\UpdateServiceAccount(
            description: isset($fields['description']) ? self::str($fields, 'description') : null,
        ));

        return $updated->id;
    }

    /**
     * The second phase of an apply: each role whose grants are to be reconciled (a synthetic
     * `Update`), and each pending role binding entry, in plan order.
     *
     * @param array<string,list<PlannedChange>> $bindings
     *
     * @return list<PlannedChange>
     */
    private function pendingEdgeReconciliations(ManagementPlan $plan, array $bindings): array
    {
        $out = [];
        foreach ($plan->changes as $change) {
            $entity = $change->entity;
            if ($entity->kind === ManifestKind::Role && ($entity->fields['grants'] ?? []) !== []) {
                $out[] = new PlannedChange($entity, ChangeAction::Update);
            }
            foreach ($bindings[self::subjectKey($entity)] ?? [] as $binding) {
                if ($binding->action !== ChangeAction::Unchanged) {
                    $out[] = $binding;
                }
            }
        }

        return $out;
    }

    /**
     * Grants what is missing, and replaces a grant held with another effect: the server keys a
     * grant by `(role, permission)`, so that is a revoke, then a grant that keeps the scopes.
     *
     * @param array<string,array<string,string>> $ids
     */
    private function reconcileRoleGrants(ManifestEntity $roleEntity, ManagementManifest $manifest, array $ids): bool
    {
        $pending = $this->pendingGrants($roleEntity, $manifest, $ids);
        if ($pending === []) {
            return false;
        }

        $roleId = $this->resolveId($ids, ManifestKind::Role, $roleEntity->name);
        $roles = $this->management->roles();

        foreach ($pending as [$permissionId, $effect, $held]) {
            $revoked = false;
            if ($held !== null) {
                try {
                    $roles->revokePermission($roleId, $permissionId);
                } catch (NotFoundError $missing) {
                    // Only AXIAM's own 404 says the grant is already gone.
                    if ($missing->getErrorCode() !== 'not_found') {
                        throw $missing;
                    }
                }
                $revoked = true;
            }

            try {
                $roles->grantPermission($roleId, new Models\GrantPermissionRequest(
                    permissionId: $permissionId,
                    effect: $effect === 'deny' ? Models\PermissionEffect::Deny : null,
                    scopeIds: $held === null || $held->scopeIds === [] ? null : $held->scopeIds,
                ));
            } catch (\Throwable $failure) {
                throw $revoked ? self::appendToMessage($failure, ' (the previous grant was already revoked; '
                    . 'the role holds neither grant of this permission)') : $failure;
            }
        }

        return true;
    }

    /**
     * One role binding entry: a create is an assign, a remove an unassign that names its
     * resource, an update an unassign then an assign. Nothing compensates a create when a
     * later remove fails: the subject then holds both, and the next apply removes the old one.
     *
     * @param array<string,array<string,string>> $ids
     *
     * @throws BindingRebindFailed when an update's re-assignment fails.
     * @throws ConflictError when the server refuses a second scope (before contract 1.75).
     */
    private function performBinding(
        PlannedChange $change,
        BindingChange $binding,
        ManagementManifest $manifest,
        array $ids,
    ): void {
        $kind = $change->entity->kind;
        $subjectId = $this->resolveId($ids, $kind, $change->entity->name);
        $roleId = $this->resolveId($ids, ManifestKind::Role, $binding->role);

        if ($change->action === ChangeAction::Remove) {
            $this->unassignIfHeld($kind, $roleId, $subjectId, $binding->resourceId);

            return;
        }

        $resourceId = $binding->resource === null
            ? null
            : ($binding->resourceId ?? $this->resolveId($ids, ManifestKind::Resource, (string) $binding->resourceKey));

        if ($change->action === ChangeAction::Update && $binding->held !== null) {
            $this->rebindRole($kind, $roleId, $subjectId, $resourceId, $binding->inherit, $binding->held);

            return;
        }

        try {
            $this->assignRole($kind, $roleId, $subjectId, $resourceId, $binding->inherit, $binding->tenantScope);
        } catch (ConflictError $conflict) {
            if (!$binding->addsScope) {
                throw $conflict;
            }
            throw new ConflictError(
                $conflict->getMessage() . ' (several scopes for one role need AXIAM 1.8.0 or later)',
                $conflict->getReasonCode(),
            );
        }
    }

    /**
     * One binding `Update`: unassign the current assignment, then assign the declared
     * one. On a failed assign, restores the previous assignment (carrying its
     * `tenant_scope` across, both times) and throws {@see BindingRebindFailed} naming
     * both outcomes — the C-12 question 7 answer this port gives.
     */
    private function rebindRole(
        ManifestKind $kind,
        string $roleId,
        string $subjectId,
        ?string $resourceId,
        bool $inherit,
        Models\RoleAssignment $previous,
    ): void {
        $previousInherit = $previous->inherit ?? true;

        $removed = $this->unassignIfHeld($kind, $roleId, $subjectId, $previous->resourceId);
        try {
            $this->assignRole($kind, $roleId, $subjectId, $resourceId, $inherit, $previous->tenantScope);
        } catch (\Throwable $assignFailure) {
            if (!$removed) {
                // This run removed nothing, so there is nothing to restore.
                throw self::sayNothingHeld($assignFailure);
            }
            try {
                $this->assignRole(
                    $kind,
                    $roleId,
                    $subjectId,
                    $previous->resourceId,
                    $previousInherit,
                    $previous->tenantScope,
                );
            } catch (\Throwable $restoreFailure) {
                throw new BindingRebindFailed($assignFailure->getMessage(), false, $restoreFailure->getMessage());
            }
            throw new BindingRebindFailed($assignFailure->getMessage(), true);
        }
    }

    /**
     * `roles.assign_to_*`, for whichever kind of subject — `inherit` reaches the wire
     * only as `false` (CONTRACT.md §27.13 S-10 rule 1), so an inheritable binding's
     * request body stays byte-for-byte what it was before contract 1.51.
     *
     * @param list<string>|null $tenantScope
     */
    private function assignRole(
        ManifestKind $kind,
        string $roleId,
        string $subjectId,
        ?string $resourceId,
        bool $inherit,
        ?array $tenantScope,
    ): void {
        $roles = $this->management->roles();
        $inheritWire = $inherit ? null : false;

        if ($kind === ManifestKind::Group) {
            $roles->assignToGroup($roleId, new Models\AssignRoleToGroupRequest(
                groupId: $subjectId,
                inherit: $inheritWire,
                resourceId: $resourceId,
                tenantScope: $tenantScope,
            ));

            return;
        }

        $roles->assignToServiceAccount($roleId, new Models\AssignRoleToServiceAccountRequest(
            serviceAccountId: $subjectId,
            inherit: $inheritWire,
            resourceId: $resourceId,
            tenantScope: $tenantScope,
        ));
    }

    /**
     * The same failure, saying as well that the subject now holds neither binding. Its class
     * and its properties stay as they were, so what a caller branches on does not change.
     */
    private static function sayNothingHeld(\Throwable $failure): \Throwable
    {
        return self::appendToMessage(
            $failure,
            ' (the previous assignment was already gone; the subject holds no such binding)',
        );
    }

    private static function appendToMessage(\Throwable $failure, string $note): \Throwable
    {
        $property = new \ReflectionProperty($failure instanceof \Error ? \Error::class : \Exception::class, 'message');
        $property->setValue($failure, $failure->getMessage() . $note);

        return $failure;
    }

    /**
     * Unassign for `apply` (contract 1.75, S2-R6). AXIAM's own `404` says the subject no
     * longer holds what the plan wanted gone, so it counts as done and yields `false`; every
     * other error propagates, a `404` without AXIAM's `not_found` body (a proxy's or an
     * ingress's) included. AXIAM's body does not tell an unknown role or subject from an
     * assignment already removed: either way nothing is left to remove.
     */
    private function unassignIfHeld(ManifestKind $kind, string $roleId, string $subjectId, ?string $resourceId): bool
    {
        try {
            $this->unassignRole($kind, $roleId, $subjectId, $resourceId);
        } catch (NotFoundError $missing) {
            if ($missing->getErrorCode() !== 'not_found') {
                throw $missing;
            }

            return false;
        }

        return true;
    }

    /** `roles.unassign_from_*`. The resource names WHICH assignment: `null` removes the tenant-wide one. */
    private function unassignRole(ManifestKind $kind, string $roleId, string $subjectId, ?string $resourceId): void
    {
        $roles = $this->management->roles();

        if ($kind === ManifestKind::Group) {
            $roles->unassignFromGroup($roleId, $subjectId, $resourceId);

            return;
        }

        $roles->unassignFromServiceAccount($roleId, $subjectId, $resourceId);
    }

    /**
     * The id of every entity that already exists, before this apply's own Create/Update
     * loop runs — built from `$existing`, the same read {@see self::planAgainst()} used
     * for this run's plan. `apply()` grows this map as each Create/Update lands, so by
     * the time edge reconciliation runs it has every entity's id, whether pre-existing
     * or created moments ago in this same run.
     *
     * @param array<string,array<string,array<string,mixed>>> $existing kind => name => object
     * @return array<string,array<string,string>> kind => name => id
     */
    private function seedIds(array $existing): array
    {
        $ids = [];
        foreach ($existing as $kindValue => $byName) {
            foreach ($byName as $name => $row) {
                $id = $row['id'] ?? null;
                if (\is_string($id)) {
                    $ids[$kindValue][$name] = $id;
                }
            }
        }

        return $ids;
    }

    /**
     * The manifest entity of `$kind` declared under manifest-local `$key`.
     *
     * Always finds one: {@see ManifestValidation::assertValid()} already refused a
     * dangling reference before the first request went out, so by the time this runs
     * every key a `depends`/grant/role-binding names is a key the manifest declares.
     */
    private function findEntityByKey(ManagementManifest $manifest, ManifestKind $kind, string $key): ManifestEntity
    {
        foreach ($manifest->entities as $entity) {
            if ($entity->kind === $kind && $entity->key === $key) {
                return $entity;
            }
        }

        throw new ManifestException(sprintf('manifest has no %s declared under key "%s"', $kind->value, $key));
    }

    /**
     * The server id `$ids` records for `$kind`'s entity named `$name`.
     *
     * @param array<string,array<string,string>> $ids
     */
    private function resolveId(array $ids, ManifestKind $kind, string $name): string
    {
        $id = $ids[$kind->value][$name] ?? null;
        if (!\is_string($id)) {
            throw new ManifestException(sprintf(
                'manifest: could not resolve the id of %s "%s" — expected it to already exist or '
                . 'to have just been created (§27.6 rule 5 ordering)',
                $kind->value,
                $name,
            ));
        }

        return $id;
    }

    /**
     * Reads the tenant's current state for every kind the manifest mentions.
     *
     * Only the kinds actually declared are scanned: a manifest that declares two
     * permissions has no business listing every group in the tenant, and on a large tenant
     * that is the difference between one request and dozens.
     *
     * @return array<string,array<string,array<string,mixed>>> kind => name => object
     */
    private function currentState(ManagementManifest $manifest): array
    {
        $kinds = [];
        foreach ($manifest->entities as $entity) {
            $kinds[$entity->kind->value] = $entity->kind;
        }

        $state = [];
        foreach ($kinds as $value => $kind) {
            $state[$value] = match ($kind) {
                ManifestKind::Resource => self::matchResources(
                    PlanReads::every(
                        fn (PageRequest $page): Page => $this->management->resources()->listItems($page),
                    ),
                    $manifest,
                ),
                ManifestKind::Permission => self::index(
                    PlanReads::every(fn (PageRequest $page): Page => $this->management->permissions()->listItems($page)),
                ),
                ManifestKind::Role => self::index(
                    PlanReads::every(fn (PageRequest $page): Page => $this->management->roles()->listItems($page)),
                ),
                ManifestKind::Group => self::index(
                    PlanReads::every(fn (PageRequest $page): Page => $this->management->groups()->listItems($page)),
                ),
                ManifestKind::ServiceAccount => self::indexServiceAccounts(
                    PlanReads::every(
                        fn (PageRequest $page): Page => $this->management->serviceAccounts()->listItems($page),
                    ),
                    $manifest,
                ),
                // §27.6.2 item 3: `get_policy`, `list_segments`, `list_profiles` — GETs only,
                // each list walked to exhaustion. The profiles are matched to their segments,
                // so they are read below, once the segments are in.
                ManifestKind::NetworkPolicy => $this->network()->readPolicy(),
                ManifestKind::NetworkSegment => $this->network()->readSegments(),
                ManifestKind::NetworkProfile => [],
            };
        }
        if (isset($kinds[ManifestKind::NetworkProfile->value])) {
            $state[ManifestKind::NetworkProfile->value] = $this->network()->readProfiles(
                $state[ManifestKind::NetworkSegment->value] ?? [],
            );
        }

        return $state;
    }

    /**
     * Keys a page of service accounts by `name`, like {@see self::index()} — with one
     * difference `index()` cannot have: a service account's `name` is NOT a unique index
     * on the server (only its `client_id` is), so a tenant can hold two accounts sharing
     * one. `plan()`/`apply()` refuse BEFORE any write when more than one existing account
     * matches a name this manifest actually declares — reconciling an arbitrary one of
     * them would be a guess neither `plan()` nor an operator reading it could see was
     * made.
     *
     * A duplicate among names the manifest does NOT mention is not this method's problem:
     * nothing here reconciles it, so nothing here needs to be able to tell it apart from
     * a single match.
     *
     * @param list<Models\ServiceAccountResponse> $items
     * @return array<string,array<string,mixed>>
     *
     * @throws ManifestException when more than one existing account matches a declared name.
     */
    private static function indexServiceAccounts(array $items, ManagementManifest $manifest): array
    {
        $declaredNames = [];
        foreach ($manifest->entities as $entity) {
            if ($entity->kind === ManifestKind::ServiceAccount) {
                $declaredNames[$entity->name] = true;
            }
        }

        $out = [];
        $seen = [];
        foreach ($items as $item) {
            if (!\is_object($item) || !method_exists($item, 'toArray')) {
                continue;
            }
            /** @var array<string,mixed> $row */
            $row = $item->jsonSerialize();
            $name = $row['name'] ?? null;
            if (!\is_string($name)) {
                continue;
            }

            if (isset($seen[$name]) && isset($declaredNames[$name])) {
                throw new ManifestException(sprintf(
                    'service account %s is ambiguous: more than one existing account is named '
                    . '%s, and a service account\'s name is not unique on the server — rename '
                    . 'one, or remove it from the manifest',
                    $name,
                    $name,
                ));
            }
            $seen[$name] = true;
            $out[$name] = $row;
        }

        return $out;
    }

    /**
     * The server row of each declared resource, filed under its manifest key. A resource is
     * matched by its name AND its parent (§27.6 rule 2): one declared without a parent is a root,
     * and the child of a parent the server does not hold yet matches nothing.
     *
     * @param list<mixed> $items
     * @return array<string,array<string,mixed>>
     *
     * @throws ManifestException when the server holds two resources of that name under that parent.
     */
    private static function matchResources(array $items, ManagementManifest $manifest): array
    {
        $rows = [];
        foreach ($items as $item) {
            if (\is_object($item) && method_exists($item, 'toArray')) {
                $rows[] = $item->jsonSerialize();
            }
        }

        $matched = [];
        foreach ($manifest->ordered() as $entity) {
            if ($entity->kind !== ManifestKind::Resource) {
                continue;
            }
            $parentKey = $entity->depends[0] ?? null;
            if ($parentKey !== null && !isset($matched[$parentKey])) {
                continue;
            }
            $parentId = $parentKey === null ? null : ($matched[$parentKey]['id'] ?? null);
            $same = array_values(array_filter(
                $rows,
                static fn (array $row): bool => ($row['name'] ?? null) === $entity->name
                    && ($row['parent_id'] ?? null) === $parentId,
            ));
            if (\count($same) > 1) {
                throw new ManifestException(sprintf(
                    'resource %s is ambiguous: the server holds %d resources named "%s" under %s',
                    $entity->key,
                    \count($same),
                    $entity->name,
                    $parentKey === null ? 'no parent' : 'the parent declared as "' . $parentKey . '"',
                ));
            }
            if ($same !== []) {
                $matched[$entity->key] = $same[0];
            }
        }

        return $matched;
    }

    /**
     * Keys a page of server objects by their `name`, which is how a declaration is matched
     * to an existing object.
     *
     * @param list<mixed> $items
     * @return array<string,array<string,mixed>>
     */
    private static function index(array $items): array
    {
        $out = [];
        foreach ($items as $item) {
            if (!\is_object($item) || !method_exists($item, 'toArray')) {
                continue;
            }
            /** @var array<string,mixed> $row */
            $row = $item->jsonSerialize();
            $name = $row['name'] ?? $row['action'] ?? null;
            if (\is_string($name)) {
                $out[$name] = $row;
            }
        }

        return $out;
    }

    /**
     * Reads one required string field out of a declaration.
     *
     * @param array<string,mixed> $fields
     */
    private static function str(array $fields, string $key): string
    {
        $value = $fields[$key] ?? null;
        if (!\is_string($value)) {
            throw new ManifestException(sprintf('manifest field "%s" must be a string', $key));
        }

        return $value;
    }
}
